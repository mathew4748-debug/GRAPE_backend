import asyncio
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import JWT_SECRET, ALGORITHM, create_access_token
from database import get_db
from models import RefreshToken, User
from schemas import LoginRequest, RefreshRequest, RegisterRequest, TokenResponse
from services.log_service import save_auth_error_log, save_login_log

router = APIRouter(prefix="/auth", tags=["인증"])
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

REFRESH_EXPIRE_DAYS = 7


class ClientLogBody(BaseModel):
    path: str
    error_type: str


def _user_id_from_request(request: Request) -> int | None:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        payload = jwt.decode(header[7:], JWT_SECRET, algorithms=[ALGORITHM])
        return payload.get("user_id")
    except JWTError:
        return None


async def _create_refresh_token(user_id: int, db: AsyncSession) -> str:
    # 기존 토큰 삭제 (1 유저 1 refresh token)
    old = await db.execute(select(RefreshToken).where(RefreshToken.user_id == user_id))
    for t in old.scalars().all():
        await db.delete(t)

    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(days=REFRESH_EXPIRE_DAYS)
    db.add(RefreshToken(user_id=user_id, token=token, expires_at=expires_at))
    await db.commit()
    return token


@router.post("/register", status_code=201)
async def register(body: RegisterRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(User).where((User.username == body.username) | (User.email == body.email))
    )
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="이미 사용 중인 username 또는 email")

    user = User(
        username=body.username,
        email=body.email,
        password_hash=pwd_ctx.hash(body.password),
    )
    db.add(user)
    await db.commit()
    return {"message": "회원가입 완료"}


@router.post("/login", response_model=TokenResponse)
async def login(request: Request, body: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == body.username))
    user = result.scalar_one_or_none()
    success = bool(user and pwd_ctx.verify(body.password, user.password_hash))

    asyncio.create_task(
        save_login_log(
            request.client.host,
            body.username,
            success,
            request.headers.get("User-Agent"),
        )
    )

    if not success:
        raise HTTPException(status_code=401, detail="아이디 또는 비밀번호 불일치")

    access_token = create_access_token(user.id, user.username, user.role)
    refresh_token = await _create_refresh_token(user.id, db)
    return {"access_token": access_token, "refresh_token": refresh_token}


@router.post("/refresh")
async def refresh(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(RefreshToken, User)
        .join(User, RefreshToken.user_id == User.id)
        .where(RefreshToken.token == body.refresh_token)
    )
    row = result.one_or_none()

    if not row:
        raise HTTPException(status_code=401, detail="유효하지 않은 리프레시 토큰")

    refresh_token, user = row

    if refresh_token.expires_at < datetime.now(timezone.utc):
        await db.delete(refresh_token)
        await db.commit()
        raise HTTPException(status_code=401, detail="만료된 리프레시 토큰")

    new_access_token = create_access_token(user.id, user.username, user.role)
    return {"access_token": new_access_token}


@router.post("/logout", status_code=204)
async def logout(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(RefreshToken).where(RefreshToken.token == body.refresh_token)
    )
    token = result.scalar_one_or_none()
    if token:
        await db.delete(token)
        await db.commit()


@router.post("/client-log", status_code=204)
async def client_log(
    request: Request,
    background_tasks: BackgroundTasks,
    body: ClientLogBody,
):
    """프론트엔드 클라이언트 사이드 리다이렉트 이벤트 로그 저장 (인증 불필요)"""
    background_tasks.add_task(
        save_auth_error_log,
        request.client.host,
        _user_id_from_request(request),
        body.path,
        body.error_type,
    )

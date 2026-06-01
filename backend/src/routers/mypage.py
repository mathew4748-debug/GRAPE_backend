from fastapi import APIRouter, Depends, HTTPException, Query
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import get_current_user
from database import get_db
from models import Comment, Post, User
from schemas import UserUpdate

router = APIRouter(prefix="/users/me", tags=["마이페이지"])
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")


@router.get("")
async def get_me(current_user: User = Depends(get_current_user)):
    return {
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "created_at": current_user.created_at,
    }


@router.put("")
async def update_me(
    body: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not pwd_ctx.verify(body.current_password, current_user.password_hash):
        raise HTTPException(status_code=401, detail="현재 비밀번호가 올바르지 않음")

    if body.email is not None:
        current_user.email = body.email
    if body.new_password is not None:
        current_user.password_hash = pwd_ctx.hash(body.new_password)
    await db.commit()
    return {"message": "정보 수정 완료"}


@router.get("/posts")
async def get_my_posts(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(Post)
        .where(Post.user_id == current_user.id, Post.is_deleted == False)
        .order_by(Post.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    posts = result.scalars().all()
    return [{"id": p.id, "title": p.title, "created_at": p.created_at} for p in posts]


@router.get("/comments")
async def get_my_comments(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(Comment, Post.title)
        .join(Post, Comment.post_id == Post.id)
        .where(Comment.user_id == current_user.id, Comment.is_deleted == False, Post.is_deleted == False)
        .order_by(Comment.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = result.all()
    return [
        {"id": c.id, "content": c.content, "post_title": title, "created_at": c.created_at}
        for c, title in rows
    ]

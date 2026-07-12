import asyncio
import os
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.exceptions import HTTPException
from fastapi.responses import JSONResponse
from jose import JWTError, jwt

load_dotenv()

from database import init_db
from routers import admin, auth, board, comment, mypage
from services.log_service import save_auth_error_log, save_error_log, save_post_request_log

_JWT_SECRET = os.getenv("JWT_SECRET", "dev_secret_change_this")
_ALGORITHM = "HS256"


def _extract_user_id(request: Request) -> int | None:
    """Authorization 헤더에서 user_id 추출 (로그 저장용, 실패 시 None 반환)"""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        payload = jwt.decode(header[7:], _JWT_SECRET, algorithms=[_ALGORITHM])
        return payload.get("user_id")
    except JWTError:
        return None


def _get_error_type(status_code: int, detail: str) -> str:
    """HTTP 에러 상태코드·메시지 → auth_error_logs의 error_type 변환"""
    if status_code == 403 and "authenticated" in detail.lower():
        return "no_token"        # HTTPBearer: Authorization 헤더 없음
    if status_code == 401 and "만료" in detail:
        return "expired_token"
    if status_code == 403:
        return "forbidden"
    return "invalid_token"        # 그 외 401 (유효하지 않은 토큰 등)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="GRAPE 게시판", lifespan=lifespan)


# ── CORS: 프론트엔드가 별도 정적 호스팅으로 분리되어 origin이 다르므로 허용 ────
# CORS_ORIGINS 환경변수에 콤마 구분으로 지정 (예: "https://grape.vercel.app,http://localhost:5500")

_cors_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )


# ── 미들웨어: POST / PUT / PATCH body 로그 ────────────────────────────────────
# request.body() 는 결과를 request._body 에 캐시하므로
# call_next 이후 라우터 핸들러가 다시 읽을 때도 동일한 바이트를 반환한다.

@app.middleware("http")
async def log_request_body(request: Request, call_next):
    body_bytes = b""
    if request.method in ("POST", "PUT", "PATCH"):
        body_bytes = await request.body()

    response = await call_next(request)

    if request.method in ("POST", "PUT", "PATCH"):
        asyncio.create_task(
            save_post_request_log(
                request.client.host,
                _extract_user_id(request),
                str(request.url.path),
                body_bytes.decode("utf-8", errors="ignore")[:500],
            )
        )

    return response


# ── 예외 핸들러: 401 / 403 인증 오류 로그 ─────────────────────────────────────

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code in (401, 403):
        asyncio.create_task(
            save_auth_error_log(
                request.client.host,
                _extract_user_id(request),
                str(request.url.path),
                _get_error_type(exc.status_code, str(exc.detail)),
            )
        )
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


# ── 예외 핸들러: 500 서버 에러 로그 ──────────────────────────────────────────
# 에러 상황이므로 응답 전 직접 await 하여 정확히 기록

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    if isinstance(exc, HTTPException):
        raise exc
    await save_error_log(request.client.host, str(request.url.path), str(exc))
    return JSONResponse(status_code=500, content={"detail": "서버 내부 오류"})


# ── 라우터 등록 ───────────────────────────────────────────────────────────────

app.include_router(auth.router)
app.include_router(board.router)
app.include_router(comment.router)
app.include_router(mypage.router)
app.include_router(admin.router)

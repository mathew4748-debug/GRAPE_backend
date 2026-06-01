from pydantic import BaseModel


# ── 인증 ──────────────────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


# ── 게시판 ────────────────────────────────────────────────────────────────────

class PostCreate(BaseModel):
    title: str
    content: str


class PostUpdate(BaseModel):
    title: str | None = None
    content: str | None = None


# ── 댓글 ──────────────────────────────────────────────────────────────────────

class CommentCreate(BaseModel):
    content: str


# ── 마이페이지 ────────────────────────────────────────────────────────────────

class UserUpdate(BaseModel):
    email: str | None = None
    new_password: str | None = None
    current_password: str  # 항상 필수

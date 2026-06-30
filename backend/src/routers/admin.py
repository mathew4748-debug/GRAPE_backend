from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import get_admin_user
from database import get_db
from models import Comment, Post, User
from services.log_service import save_admin_log

router = APIRouter(prefix="/admin", tags=["관리자"])


# ── 유저 관리 ────────────────────────────────────────────────────────────────

@router.get("/users")
async def list_users(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(User).order_by(User.created_at.desc()).offset(offset).limit(limit)
    )
    users = result.scalars().all()
    return [
        {"id": u.id, "username": u.username, "email": u.email, "role": u.role, "created_at": u.created_at}
        for u in users
    ]


@router.delete("/users/{user_id}")
async def delete_user(
    request: Request,
    background_tasks: BackgroundTasks,
    user_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="본인 계정은 삭제할 수 없음")

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="사용자를 찾을 수 없음")

    await db.delete(user)
    await db.commit()

    background_tasks.add_task(save_admin_log, admin.id, "delete_user", user_id, "user", request.client.host)
    return {"message": "사용자 삭제 완료"}


# ── 게시글 / 댓글 관리 ────────────────────────────────────────────────────────

@router.get("/posts")
async def list_all_posts(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(Post, User.username)
        .join(User, Post.user_id == User.id)
        .order_by(Post.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = result.all()
    return [
        {"id": p.id, "title": p.title, "username": username, "created_at": p.created_at, "is_deleted": p.is_deleted}
        for p, username in rows
    ]


@router.delete("/posts/{post_id}")
async def admin_delete_post(
    request: Request,
    background_tasks: BackgroundTasks,
    post_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    result = await db.execute(select(Post).where(Post.id == post_id))
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=404, detail="게시글을 찾을 수 없음")

    post.is_deleted = True
    await db.execute(
        update(Comment)
        .where(Comment.post_id == post_id, Comment.is_deleted == False)
        .values(is_deleted=True)
    )
    await db.commit()

    background_tasks.add_task(save_admin_log, admin.id, "delete_post", post_id, "post", request.client.host)
    return {"message": "게시글 삭제 완료"}


@router.delete("/comments/{comment_id}")
async def admin_delete_comment(
    request: Request,
    background_tasks: BackgroundTasks,
    comment_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    result = await db.execute(select(Comment).where(Comment.id == comment_id))
    comment = result.scalar_one_or_none()
    if not comment:
        raise HTTPException(status_code=404, detail="댓글을 찾을 수 없음")

    comment.is_deleted = True
    await db.commit()

    background_tasks.add_task(save_admin_log, admin.id, "delete_comment", comment_id, "comment", request.client.host)
    return {"message": "댓글 삭제 완료"}

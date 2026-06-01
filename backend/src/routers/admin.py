from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import get_admin_user
from database import get_db
from models import (
    AdminActionLog, AuthErrorLog, Comment, ErrorLog,
    LoginLog, Post, PostRequestLog, ThreatLog, User,
)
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


# ── 로그 조회 ────────────────────────────────────────────────────────────────

@router.get("/logs/login")
async def get_login_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(LoginLog).order_by(LoginLog.id.desc()).offset(offset).limit(limit)
    )
    logs = result.scalars().all()
    return [
        {"id": l.id, "ip": l.ip, "username": l.username, "success": l.success,
         "user_agent": l.user_agent, "timestamp": l.timestamp}
        for l in logs
    ]


@router.get("/logs/requests")
async def get_request_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(PostRequestLog).order_by(PostRequestLog.id.desc()).offset(offset).limit(limit)
    )
    logs = result.scalars().all()
    return [
        {"id": l.id, "ip": l.ip, "user_id": l.user_id, "path": l.path,
         "body": l.body, "timestamp": l.timestamp}
        for l in logs
    ]


@router.get("/logs/auth-errors")
async def get_auth_error_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(AuthErrorLog).order_by(AuthErrorLog.id.desc()).offset(offset).limit(limit)
    )
    logs = result.scalars().all()
    return [
        {"id": l.id, "ip": l.ip, "user_id": l.user_id, "path": l.path,
         "error_type": l.error_type, "timestamp": l.timestamp}
        for l in logs
    ]


@router.get("/logs/errors")
async def get_error_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(ErrorLog).order_by(ErrorLog.id.desc()).offset(offset).limit(limit)
    )
    logs = result.scalars().all()
    return [
        {"id": l.id, "ip": l.ip, "path": l.path,
         "error_message": l.error_message, "timestamp": l.timestamp}
        for l in logs
    ]


@router.get("/logs/admin-actions")
async def get_admin_action_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    result = await db.execute(
        select(AdminActionLog).order_by(AdminActionLog.id.desc()).offset(offset).limit(limit)
    )
    logs = result.scalars().all()
    return [
        {"id": l.id, "admin_id": l.admin_id, "action": l.action, "target_id": l.target_id,
         "target_type": l.target_type, "ip": l.ip, "timestamp": l.timestamp}
        for l in logs
    ]


@router.get("/logs/threats")
async def get_threat_logs(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    threat_type: str | None = Query(None),
    severity: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(get_admin_user),
):
    offset = (page - 1) * limit
    stmt = select(ThreatLog).order_by(ThreatLog.id.desc()).offset(offset).limit(limit)
    if threat_type:
        stmt = stmt.where(ThreatLog.threat_type == threat_type)
    if severity:
        stmt = stmt.where(ThreatLog.severity == severity)

    result = await db.execute(stmt)
    logs = result.scalars().all()
    return [
        {
            "id": log.id,
            "ip": log.ip,
            "threat_type": log.threat_type,
            "severity": log.severity,
            "raw_content": log.raw_content,
            "ai_report": log.ai_report,
            "notified_at": log.notified_at,
        }
        for log in logs
    ]

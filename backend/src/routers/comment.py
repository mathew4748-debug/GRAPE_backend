from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import get_current_user
from database import get_db
from models import Comment, Post, User
from schemas import CommentCreate

router = APIRouter(tags=["댓글"])


@router.post("/posts/{post_id}/comments", status_code=201)
async def create_comment(
    post_id: int,
    body: CommentCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Post).where(Post.id == post_id, Post.is_deleted == False))
    if not result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="게시글을 찾을 수 없음")

    comment = Comment(post_id=post_id, user_id=current_user.id, content=body.content)
    db.add(comment)
    await db.commit()
    await db.refresh(comment)
    return {"id": comment.id, "message": "댓글 작성 완료"}


@router.delete("/comments/{comment_id}")
async def delete_comment(
    comment_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Comment).where(Comment.id == comment_id, Comment.is_deleted == False))
    comment = result.scalar_one_or_none()
    if not comment:
        raise HTTPException(status_code=404, detail="댓글을 찾을 수 없음")
    if comment.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="삭제 권한 없음")

    comment.is_deleted = True
    await db.commit()
    return {"message": "댓글 삭제 완료"}

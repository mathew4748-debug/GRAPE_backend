from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from core.auth import get_current_user
from database import get_db
from models import Comment, Post, User
from schemas import PostCreate, PostUpdate

router = APIRouter(prefix="/posts", tags=["게시판"])


# ── 검색은 /{post_id} 보다 먼저 등록해야 라우팅 충돌 방지 ─────────────────────

@router.get("/search")
async def search_posts(
    q: str | None = Query(None),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    if not q:
        raise HTTPException(status_code=400, detail="검색어를 입력하세요")

    offset = (page - 1) * limit
    stmt = (
        select(Post, User.username, func.count(Comment.id).label("comment_count"))
        .join(User, Post.user_id == User.id)
        .outerjoin(
            Comment,
            (Comment.post_id == Post.id) & (Comment.is_deleted == False),
        )
        .where(Post.is_deleted == False)
        .where((Post.title.ilike(f"%{q}%")) | (Post.content.ilike(f"%{q}%")))
        .group_by(Post.id, User.username)
        .order_by(Post.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = (await db.execute(stmt)).all()
    return [
        {"id": p.id, "title": p.title, "username": username, "created_at": p.created_at, "comment_count": count}
        for p, username, count in rows
    ]


@router.get("")
async def get_posts(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    offset = (page - 1) * limit
    stmt = (
        select(Post, User.username, func.count(Comment.id).label("comment_count"))
        .join(User, Post.user_id == User.id)
        .outerjoin(
            Comment,
            (Comment.post_id == Post.id) & (Comment.is_deleted == False),
        )
        .where(Post.is_deleted == False)
        .group_by(Post.id, User.username)
        .order_by(Post.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = (await db.execute(stmt)).all()
    return [
        {"id": p.id, "title": p.title, "username": username, "created_at": p.created_at, "comment_count": count}
        for p, username, count in rows
    ]


@router.get("/{post_id}")
async def get_post(post_id: int, db: AsyncSession = Depends(get_db)):
    row = (
        await db.execute(
            select(Post, User.username)
            .join(User, Post.user_id == User.id)
            .where(Post.id == post_id, Post.is_deleted == False)
        )
    ).one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="게시글을 찾을 수 없음")

    post, username = row

    comment_rows = (
        await db.execute(
            select(Comment, User.username)
            .join(User, Comment.user_id == User.id)
            .where(Comment.post_id == post_id, Comment.is_deleted == False)
            .order_by(Comment.created_at.asc())
        )
    ).all()

    return {
        "id": post.id,
        "title": post.title,
        "content": post.content,
        "username": username,
        "created_at": post.created_at,
        "updated_at": post.updated_at,
        "comments": [
            {"id": c.id, "content": c.content, "username": u, "created_at": c.created_at}
            for c, u in comment_rows
        ],
    }


@router.post("", status_code=201)
async def create_post(
    body: PostCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    post = Post(user_id=current_user.id, title=body.title, content=body.content)
    db.add(post)
    await db.commit()
    await db.refresh(post)
    return {"id": post.id, "message": "게시글 작성 완료"}


@router.put("/{post_id}")
async def update_post(
    post_id: int,
    body: PostUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Post).where(Post.id == post_id, Post.is_deleted == False))
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=404, detail="게시글을 찾을 수 없음")
    if post.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="수정 권한 없음")

    if body.title is not None:
        post.title = body.title
    if body.content is not None:
        post.content = body.content
    await db.commit()
    return {"message": "게시글 수정 완료"}


@router.delete("/{post_id}")
async def delete_post(
    post_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Post).where(Post.id == post_id, Post.is_deleted == False))
    post = result.scalar_one_or_none()
    if not post:
        raise HTTPException(status_code=404, detail="게시글을 찾을 수 없음")
    if post.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=403, detail="삭제 권한 없음")

    post.is_deleted = True
    await db.execute(
        update(Comment)
        .where(Comment.post_id == post_id, Comment.is_deleted == False)
        .values(is_deleted=True)
    )
    await db.commit()
    return {"message": "게시글 삭제 완료"}

"""
각 함수는 독립적인 DB 세션을 생성한다.
BackgroundTasks / asyncio.create_task 에서 호출되므로
요청의 세션이 닫힌 뒤에도 안전하게 커밋 가능.
"""
from database import AsyncSessionLocal
from models import AdminActionLog, AuthErrorLog, ErrorLog, LoginLog, PostRequestLog


async def save_login_log(ip: str, username: str, success: bool, user_agent: str | None) -> None:
    async with AsyncSessionLocal() as db:
        db.add(LoginLog(ip=ip, username=username, success=success, user_agent=user_agent))
        await db.commit()


async def save_post_request_log(ip: str, user_id: int | None, path: str, body: str | None) -> None:
    async with AsyncSessionLocal() as db:
        db.add(PostRequestLog(ip=ip, user_id=user_id, path=path, body=body))
        await db.commit()


async def save_auth_error_log(ip: str, user_id: int | None, path: str, error_type: str) -> None:
    async with AsyncSessionLocal() as db:
        db.add(AuthErrorLog(ip=ip, user_id=user_id, path=path, error_type=error_type))
        await db.commit()


async def save_error_log(ip: str, path: str, error_message: str) -> None:
    async with AsyncSessionLocal() as db:
        db.add(ErrorLog(ip=ip, path=path, error_message=error_message[:500]))
        await db.commit()


async def save_admin_log(admin_id: int, action: str, target_id: int, target_type: str, ip: str) -> None:
    async with AsyncSessionLocal() as db:
        db.add(AdminActionLog(
            admin_id=admin_id,
            action=action,
            target_id=target_id,
            target_type=target_type,
            ip=ip,
        ))
        await db.commit()

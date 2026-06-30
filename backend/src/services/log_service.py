import os

import httpx

GRAPE_API_URL = os.getenv("GRAPE_API_URL", "http://grape:9000")


async def _post(path: str, payload: dict) -> None:
    async with httpx.AsyncClient(timeout=2.0) as client:
        try:
            await client.post(f"{GRAPE_API_URL}{path}", json=payload)
        except Exception:
            pass  # GRAPE 서버 장애가 서비스에 영향 주지 않도록


async def save_login_log(ip: str, username: str, success: bool, user_agent: str | None) -> None:
    await _post("/events/login", {"ip": ip, "username": username, "success": success, "user_agent": user_agent})


async def save_post_request_log(ip: str, user_id: int | None, path: str, body: str | None) -> None:
    await _post("/events/request", {"ip": ip, "user_id": user_id, "path": path, "body": body})


async def save_auth_error_log(ip: str, user_id: int | None, path: str, error_type: str) -> None:
    await _post("/events/auth-error", {"ip": ip, "user_id": user_id, "path": path, "error_type": error_type})


async def save_error_log(ip: str, path: str, error_message: str) -> None:
    await _post("/events/error", {"ip": ip, "path": path, "error_message": error_message})


async def save_admin_log(
    admin_id: int, action: str, target_id: int | None, target_type: str | None, ip: str
) -> None:
    await _post(
        "/events/admin-action",
        {"admin_id": admin_id, "action": action, "target_id": target_id, "target_type": target_type, "ip": ip},
    )

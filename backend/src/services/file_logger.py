"""
threat_logs를 제외한 DB 로그 테이블(login/post_request/auth_error/error/admin_action)을
파일로도 동시에 남기기 위한 로거 모음.

새 경로를 만들지 않고, 기존 logs/nginx 폴더를 그대로 공유해서 사용한다.
(docker-compose.yml에서 backend도 ./logs/nginx:/var/log/nginx 로 마운트)
nginx 자체 access.log/error.log와 파일명이 겹치지 않도록, 앱(backend) 로그는 전부 app_ 접두사를 붙인다.

FileHandler는 생성 시점(handler = FileHandler(...))에 바로 파일을 열기 때문에,
compose up으로 컨테이너가 뜨고 이 모듈이 import되는 순간 로그 한 줄 없어도
빈 로그 파일이 즉시 생성된다.
"""
import logging
import os

LOG_DIR = os.getenv("LOG_DIR", "logs")
os.makedirs(LOG_DIR, exist_ok=True)


def _make_logger(name: str, filename: str) -> logging.Logger:
    logger = logging.getLogger(f"file.{name}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:  # --reload로 모듈이 재평가돼도 핸들러 중복 추가 방지
        handler = logging.FileHandler(os.path.join(LOG_DIR, filename), encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        logger.addHandler(handler)
        logger.propagate = False
    return logger


login_logger = _make_logger("login", "app_login.log")
post_request_logger = _make_logger("post_request", "app_post_request.log")
auth_error_logger = _make_logger("auth_error", "app_auth_error.log")
error_logger = _make_logger("error", "app_error.log")
admin_action_logger = _make_logger("admin_action", "app_admin_action.log")

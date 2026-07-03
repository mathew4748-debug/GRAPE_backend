"""
Postgres 네이티브 로그(logging_collector가 쓰는 텍스트 파일)를 짧은 간격으로 폴링하여
mod/ddl 쿼리 및 접속/해제 이벤트를 파싱한 뒤 SQLite에 저장하고, 같은 내용을
JSON Lines 파일로도 미러링한다.

inotify(watchdog) 기반 실시간 감지도 시도해봤지만, db 컨테이너와 이 컨테이너가 각자
별도로 같은 호스트 폴더를 마운트하는 구조라 Docker Desktop(macOS)의 파일 공유 방식에서는
다른 컨테이너가 쓴 변경 이벤트가 전달되지 않는 경우가 있어 폴링 방식으로 되돌렸다.
폴링은 파일시스템 이벤트 전파에 의존하지 않고 직접 파일을 열어 확인하므로 어떤 환경에서도
동일하게 동작한다. 간격을 짧게(기본 1초) 잡아 사실상 즉시에 가깝게 반영한다.

모니터링 대상 앱(backend)의 코드/스키마에 전혀 의존하지 않는다.
Postgres를 쓰는 어떤 웹 서비스에도 이 파일 하나만 붙이면 재사용할 수 있도록 설계했다.

log_line_prefix는 아래 형태를 전제로 한다 (docker-compose.yml db 서비스 설정과 짝을 이룸).
    %m [%p] %h %u@%d
    예) 2026-07-03 11:11:47.460 UTC [56] 172.18.0.4 grape@grape_db LOG:  statement: BEGIN;
"""
import json
import os
import re
import sqlite3
import time

POSTGRES_LOG_PATH = os.getenv("POSTGRES_LOG_PATH", "/var/log/postgresql/postgres.log")
OUTPUT_LOG_PATH = os.getenv("OUTPUT_LOG_PATH", "/var/log/detection/db_access.log")
SQLITE_PATH = os.getenv("SQLITE_PATH", "data/db_access.sqlite3")
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "1"))

# 새 로그 엔트리의 시작 줄만 매칭한다. 매칭되지 않는 줄은 직전 엔트리의 연속 줄(멀티라인
# SQL, 파라미터 목록 등)로 취급한다.
LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} \S+)\s+"
    r"\[(?P<pid>\d+)\]\s*"
    r"(?P<context>.*?)"
    r"(?P<level>LOG|DETAIL|STATEMENT|ERROR|WARNING|NOTICE|HINT|CONTEXT):\s*"
    r"(?P<message>.*)$"
)
# context 부분(host, user@db)은 접속 초기에는 비어있거나 [unknown] 상태일 수 있어 느슨하게 파싱한다.
CONTEXT_RE = re.compile(r"^(?:(?P<host>\S+)\s+)?(?:(?P<user>[^\s@]+)@(?P<database>\S+))?\s*$")


def _classify(message: str) -> str:
    if message.startswith(("connection received", "connection authorized", "connection authenticated")):
        return "connection"
    if message.startswith("disconnection"):
        return "disconnection"
    if message.startswith(("statement:", "execute")):
        return "statement"
    return "other"


def _parse_entries(raw_text: str) -> list[dict]:
    entries: list[dict] = []
    current: dict | None = None

    for line in raw_text.splitlines():
        match = LINE_RE.match(line)
        if match:
            if current:
                entries.append(current)
            context = (match.group("context") or "").strip()
            ctx_match = CONTEXT_RE.match(context)
            message = match.group("message")
            current = {
                "timestamp": match.group("timestamp"),
                "pid": match.group("pid"),
                "host": ctx_match.group("host") if ctx_match else None,
                "db_user": ctx_match.group("user") if ctx_match else None,
                "database": ctx_match.group("database") if ctx_match else None,
                "level": match.group("level"),
                "event_type": _classify(message),
                "message": message,
            }
        elif current is not None:
            current["message"] += "\n" + line

    if current:
        entries.append(current)
    return entries


def _init_db(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS db_access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            pid TEXT,
            host TEXT,
            db_user TEXT,
            database TEXT,
            level TEXT,
            event_type TEXT,
            message TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ingest_state (
            file_path TEXT PRIMARY KEY,
            byte_offset INTEGER NOT NULL
        )
    """)
    conn.commit()


def _get_offset(conn: sqlite3.Connection, path: str) -> int:
    row = conn.execute(
        "SELECT byte_offset FROM ingest_state WHERE file_path = ?", (path,)
    ).fetchone()
    return row[0] if row else 0


def _set_offset(conn: sqlite3.Connection, path: str, offset: int) -> None:
    conn.execute(
        "INSERT INTO ingest_state (file_path, byte_offset) VALUES (?, ?) "
        "ON CONFLICT(file_path) DO UPDATE SET byte_offset = excluded.byte_offset",
        (path, offset),
    )
    conn.commit()


def _read_complete_lines(path: str, offset: int) -> tuple[str, int]:
    """offset부터 읽되, 아직 개행으로 끝나지 않은 마지막 줄(쓰는 도중일 수 있음)은
    제외하고 반환한다. 다음 폴링에서 이어서 읽도록 오프셋을 그만큼만 전진시킨다."""
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read()

    if not data:
        return "", offset

    last_newline = data.rfind(b"\n")
    if last_newline == -1:
        return "", offset

    complete = data[: last_newline + 1]
    return complete.decode("utf-8", errors="replace"), offset + len(complete)


def _ingest_once(conn: sqlite3.Connection) -> None:
    if not os.path.exists(POSTGRES_LOG_PATH):
        return

    offset = _get_offset(conn, POSTGRES_LOG_PATH)
    # 로테이션 없이 쓰지만, 혹시 파일이 초기화된 경우(재생성 등)를 대비해 방어
    if offset > os.path.getsize(POSTGRES_LOG_PATH):
        offset = 0

    raw_text, new_offset = _read_complete_lines(POSTGRES_LOG_PATH, offset)
    if not raw_text:
        return

    entries = _parse_entries(raw_text)
    if not entries:
        _set_offset(conn, POSTGRES_LOG_PATH, new_offset)
        return

    os.makedirs(os.path.dirname(OUTPUT_LOG_PATH), exist_ok=True)
    with open(OUTPUT_LOG_PATH, "a", encoding="utf-8") as out:
        for entry in entries:
            conn.execute(
                "INSERT INTO db_access_logs "
                "(timestamp, pid, host, db_user, database, level, event_type, message) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    entry["timestamp"], entry["pid"], entry["host"],
                    entry["db_user"], entry["database"], entry["level"],
                    entry["event_type"], entry["message"],
                ),
            )
            out.write(json.dumps(entry, ensure_ascii=False) + "\n")

    conn.commit()
    _set_offset(conn, POSTGRES_LOG_PATH, new_offset)


def main() -> None:
    os.makedirs(os.path.dirname(SQLITE_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(SQLITE_PATH)
    _init_db(conn)

    # 실제 로그 엔트리가 아직 없어도, 다른 로그 파일들과 동일하게 존재를 보장한다.
    os.makedirs(os.path.dirname(OUTPUT_LOG_PATH), exist_ok=True)
    open(OUTPUT_LOG_PATH, "a", encoding="utf-8").close()

    print(f"[db_log_ingestor] watching {POSTGRES_LOG_PATH} every {POLL_INTERVAL}s", flush=True)

    while True:
        _ingest_once(conn)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()

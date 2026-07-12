"""
하나 이상의 로그 서버(logserver/log_server.py)를 짧은 간격으로 HTTP 폴링하여
각 서버가 제공하는 모든 로그 파일을 offset 기반으로 수집한다.

수집 규칙:
  - PARSE_FILE(기본 postgres.log): Postgres mod/ddl 쿼리를 구조화 파싱해
    SQLite(db_access_logs)에 저장하고 db_access.log(JSON Lines)로도 미러링한다.
  - 그 외 모든 파일(app_*.log, access.log, error.log, modsec_audit.log 등):
    새로 늘어난 줄을 OUTPUT_DIR/<파일명> 으로 그대로 미러링한다.

이렇게 하면 물리적으로 흩어져 있는 로그(웹 서비스 VM의 postgres/app 로그,
보안 레이어 VM의 nginx/waf 로그)가 모두 탐지 엔진이 있는 곳(VM1)의
OUTPUT_DIR 한곳으로 모인다.

모니터링 대상 앱(backend)의 코드/스키마에 전혀 의존하지 않는다.
GET /logs 로 파일 목록을 받아 자동으로 폴링하므로, 로그 서버에 새 로그 파일이
추가되면 별도 설정 없이 자동으로 수집 대상에 포함된다.

log_line_prefix는 아래 형태를 전제로 한다 (docker-compose db 서비스 설정과 짝을 이룸).
    %m [%p] %h %u@%d
    예) 2026-07-03 11:11:47.460 UTC [56] 172.18.0.4 grape@grape_db LOG:  statement: BEGIN;
"""
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request

LOG_SERVERS = [u.strip().rstrip("/") for u in os.getenv("LOG_SERVERS", "http://logserver:9000").split(",") if u.strip()]
PARSE_FILE = os.getenv("PARSE_FILE", "postgres.log")
OUTPUT_DIR = os.getenv("OUTPUT_DIR", "/var/log/detection")
PARSED_OUTPUT_PATH = os.getenv("PARSED_OUTPUT_PATH", os.path.join(OUTPUT_DIR, "db_access.log"))
SQLITE_PATH = os.getenv("SQLITE_PATH", "data/db_access.sqlite3")
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "1"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "5"))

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


def _get_offset(conn: sqlite3.Connection, source: str) -> int:
    row = conn.execute(
        "SELECT byte_offset FROM ingest_state WHERE file_path = ?", (source,)
    ).fetchone()
    return row[0] if row else 0


def _set_offset(conn: sqlite3.Connection, source: str, offset: int) -> None:
    conn.execute(
        "INSERT INTO ingest_state (file_path, byte_offset) VALUES (?, ?) "
        "ON CONFLICT(file_path) DO UPDATE SET byte_offset = excluded.byte_offset",
        (source, offset),
    )
    conn.commit()


def _http_get_json(url: str):
    try:
        with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT) as res:
            return json.loads(res.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[db_log_ingestor] request failed: {url} ({exc})", flush=True)
        return None


def _list_files(server: str) -> list[dict]:
    result = _http_get_json(f"{server}/logs")
    return result if isinstance(result, list) else []


def _fetch(server: str, name: str, offset: int) -> tuple[str, int] | None:
    payload = _http_get_json(f"{server}/logs/{name}?offset={offset}")
    if payload is None:
        return None
    try:
        return payload["content"], payload["next_offset"]
    except (KeyError, TypeError):
        return None


def _ingest_parsed(conn: sqlite3.Connection, source: str, content: str, new_offset: int) -> None:
    entries = _parse_entries(content)
    if not entries:
        _set_offset(conn, source, new_offset)
        return
    # INSERT와 offset 갱신을 한 트랜잭션으로 묶는다. 분리하면 도중에 죽었을 때
    # "저장은 됐는데 offset은 예전 값"이 되어 다음 폴링에서 중복 저장된다.
    with open(PARSED_OUTPUT_PATH, "a", encoding="utf-8") as out:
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
        conn.execute(
            "INSERT INTO ingest_state (file_path, byte_offset) VALUES (?, ?) "
            "ON CONFLICT(file_path) DO UPDATE SET byte_offset = excluded.byte_offset",
            (source, new_offset),
        )
    conn.commit()


def _ingest_raw(conn: sqlite3.Connection, source: str, name: str, content: str, new_offset: int) -> None:
    with open(os.path.join(OUTPUT_DIR, name), "a", encoding="utf-8") as out:
        out.write(content)
    _set_offset(conn, source, new_offset)


def _ingest_once(conn: sqlite3.Connection) -> None:
    for server in LOG_SERVERS:
        for info in _list_files(server):
            name = info.get("name")
            if not name:
                continue
            source = f"{server}/logs/{name}"
            offset = _get_offset(conn, source)
            fetched = _fetch(server, name, offset)
            if fetched is None:
                continue
            content, new_offset = fetched
            if not content:
                if new_offset != offset:
                    _set_offset(conn, source, new_offset)
                continue
            if name == PARSE_FILE:
                _ingest_parsed(conn, source, content, new_offset)
            else:
                _ingest_raw(conn, source, name, content, new_offset)


def main() -> None:
    os.makedirs(os.path.dirname(SQLITE_PATH) or ".", exist_ok=True)
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    conn = sqlite3.connect(SQLITE_PATH)
    _init_db(conn)

    # 파싱 결과 파일은 아직 로그가 없어도 존재를 보장한다 (raw 미러 파일들은 첫 폴링에 생성됨).
    open(PARSED_OUTPUT_PATH, "a", encoding="utf-8").close()

    print(f"[db_log_ingestor] polling {LOG_SERVERS} every {POLL_INTERVAL}s", flush=True)

    while True:
        _ingest_once(conn)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()

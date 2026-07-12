"""
VM2에서 실행되는 로그 서빙 HTTP 서버.

VM1의 detection(탐지 엔진)이 폴링으로 로그를 가져갈 수 있도록,
마운트된 로그 디렉토리의 파일들을 offset 기반으로 노출한다.

모니터링 대상 앱(backend)의 코드/스키마에 전혀 의존하지 않는다.
LOG_DIRS에 지정된 디렉토리의 *.log 파일이면 무엇이든 서빙하므로,
어떤 웹 서비스에도 이 파일 하나만 붙이면 재사용할 수 있다.

API:
  GET /logs
      서빙 가능한 로그 파일 목록. [{"name": "postgres.log", "size": 1234}, ...]
  GET /logs/<name>?offset=N
      해당 파일의 N바이트 지점부터 "개행으로 끝난 완전한 줄"까지만 반환.
      {"content": "...", "next_offset": M, "size": S}
      쓰는 도중인 마지막 미완성 줄은 제외되며, next_offset도 그만큼만 전진한다.
      클라이언트(detection)는 next_offset을 저장해뒀다가 다음 폴링에 넘기면 된다.

보안:
  - 파일명은 basename만 허용 (경로 순회 차단)
  - LOG_DIRS 안의 .log 파일만 노출
  - 네트워크 접근 제한은 VM2 방화벽(VM1 IP만 허용)이 담당
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOG_DIRS = [d for d in os.getenv("LOG_DIRS", "/var/log/postgresql:/var/log/nginx").split(":") if d]
PORT = int(os.getenv("PORT", "9000"))


def _resolve(name: str) -> str | None:
    """basename만 받아 LOG_DIRS에서 실제 경로를 찾는다. 순회 시도는 거부."""
    if name != os.path.basename(name) or not name.endswith(".log"):
        return None
    for d in LOG_DIRS:
        path = os.path.join(d, name)
        if os.path.isfile(path):
            return path
    return None


def _list_logs() -> list[dict]:
    files = []
    for d in LOG_DIRS:
        if not os.path.isdir(d):
            continue
        for entry in sorted(os.listdir(d)):
            path = os.path.join(d, entry)
            if entry.endswith(".log") and os.path.isfile(path):
                files.append({"name": entry, "size": os.path.getsize(path)})
    return files


def _read_complete_lines(path: str, offset: int) -> tuple[str, int]:
    """offset부터 읽되, 아직 개행으로 끝나지 않은 마지막 줄은 제외하고 반환한다."""
    size = os.path.getsize(path)
    if offset > size:  # 파일이 초기화(재생성)된 경우 방어
        offset = 0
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


class LogHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict | list) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (http.server 규약)
        parsed = urlparse(self.path)

        if parsed.path == "/logs":
            self._send_json(200, _list_logs())
            return

        if parsed.path.startswith("/logs/"):
            name = parsed.path[len("/logs/"):]
            path = _resolve(name)
            if path is None:
                self._send_json(404, {"detail": "unknown log file"})
                return
            try:
                offset = int(parse_qs(parsed.query).get("offset", ["0"])[0])
            except ValueError:
                self._send_json(400, {"detail": "invalid offset"})
                return
            if offset < 0:
                offset = 0
            content, next_offset = _read_complete_lines(path, offset)
            self._send_json(200, {
                "content": content,
                "next_offset": next_offset,
                "size": os.path.getsize(path),
            })
            return

        self._send_json(404, {"detail": "not found"})

    def log_message(self, format: str, *args) -> None:
        # 폴링이 1초마다 오므로 요청 로그는 남기지 않는다 (자기 자신이 노이즈가 되는 것 방지)
        pass


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), LogHandler)
    print(f"[log_server] serving {LOG_DIRS} on :{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

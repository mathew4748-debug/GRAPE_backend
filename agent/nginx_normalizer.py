import re
from datetime import datetime
from urllib.parse import urlsplit

from BaseNormalizer import *

class Nginx(BaseEvent):

    NGINX_LOG_PATTERN = re.compile(
        r"""
        ^(?P<remote_addr>\S+)\s+
        (?P<remote_ident>\S+)\s+
        (?P<remote_user>\S+)\s+
        \[(?P<time_local>[^\]]+)\]\s+
        "(?P<method>\S+)\s+
        (?P<request_target>\S+)\s+
        HTTP/(?P<http_version>[^"]+)"\s+
        (?P<status>\d{3})\s+
        (?P<body_bytes_sent>\d+|-)\s+
        "(?P<referer>(?:\\.|[^"])*)"\s+
        "(?P<user_agent>(?:\\.|[^"])*)"\s+
        "(?P<x_forwarded_for>(?:\\.|[^"])*)"
        $
        """,
        re.VERBOSE
    )

    def normalize_log(self, raw: str) -> dict:
        parsed = self._parse(raw)

        data = self.base_event()
        request_url = urlsplit(parsed["request_target"])

        data["@timestamp"] = datetime.strptime(
            parsed["time_local"],
            "%d/%b/%Y:%H:%M:%S %z"
        ).isoformat()

        data["event"].update({
            "module": "nginx",
            "dataset": "access.log",
            "kind": "event",
            "action": parsed["method"].lower(),
            "outcome": (
                "success"
                if parsed["status"] < 400
                else "failure"
            )
        })

        data["source"]["src_ip"] = parsed["remote_addr"]

        data["http"] = {
            "version": parsed["http_version"],
            "request": {
                "method": parsed["method"],
                "referrer": parsed["referer"]
            },
            "response": {
                "status_code": parsed["status"],
                "body": {
                    "bytes": parsed["body_bytes_sent"]
                }
            }
        }

        data["url"] = {
            "original": parsed["request_target"],
            "path": request_url.path,
            "query": request_url.query or None
        }

        #data["user_agent"] = {
        #    "original": parsed["user_agent"]
        #}

        data["transaction"] = {
            "remote_user": parsed["remote_user"],
            "x_forwarded_for": parsed["x_forwarded_for"]
        }
               
        return data

    def _parse(self, raw: str) -> dict:
        match = self.NGINX_LOG_PATTERN.match(raw.strip())

        if match is None:
            raise ValueError(
                f"Nginx 로그 형식과 일치하지 않습니다: {raw}"
            )

        parsed = match.groupdict()

        parsed["status"] = int(parsed["status"])

        parsed["body_bytes_sent"] = (
            int(parsed["body_bytes_sent"])
            if parsed["body_bytes_sent"] != "-"
            else None
        )

        for field in (
            "remote_user",
            "referer",
            "user_agent",
            "x_forwarded_for"
        ):
            if parsed[field] in ("", "-"):
                parsed[field] = None
                
        return parsed
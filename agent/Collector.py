import json
from pathlib import Path
from urllib.parse import unquote

from modsecurity_normalizer import modsecurity
from nginx_normalizer import Nginx

#로그별 정규화 클래스 인스턴스 생성
MAP = {
    "modsecurity": modsecurity(),
    "nginx": Nginx()
}

def collect_log(log_path):
    normalized_logs = []
    for source in log_path:
        Type = source["type"]
        file_path = source["path"]   
        
        normalizer = MAP.get(Type)
        
        if normalizer is None:
            print(f"Unsupported log type: {Type}")
            continue
        
        with Path(file_path).open("r", encoding="utf-8") as f:
            for line in f:
                try:
                    log = json.loads(line) #파이썬 딕셔너리 객체로 파싱
                    normalized_logs.extend(normalizer.normalize_log(log))
                except json.JSONDecodeError: #json 형식이 아닌 문자열은 바로 정규화
                    normalized_logs.append(normalizer.normalize_log(line))         
    
    return normalized_logs
                
                #uri = log.get("transaction", {}).get("request", {}).get("uri", "")
                #messages = log.get("transaction", {}).get("messages", [])
                #normalize_log(log)
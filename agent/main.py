from pathlib import Path
from Collector import collect_log

#각 로그 유형과 파일Path 매핑 리스트
log_path = [
    {
        "type": "modsecurity",
        "path": Path(r"..\logs\modsecurity\modsec_audit.log")
    },
    {
        "type": "nginx",
        "path": Path(r"..\logs\nginx\access.log")
    }
]

def main():
    normalized_logs = collect_log(log_path)
    for log in normalized_logs:
        print(log)

if __name__ == "__main__":
    main()

#db_log = Path(r'.\detection\db_access.log')
#postgres_log = Path(r'.\logs\postgres\postgres.log')


#!/bin/sh
# waf 컨테이너 시작 시, 존재하지 않는 로그 디렉토리/파일만 자동 생성
# mkdir -p, touch 모두 이미 있으면 아무 동작 없이 통과되므로 별도 존재 체크 불필요
set -e

mkdir -p /var/log/modsecurity /var/log/nginx

touch /var/log/modsecurity/modsec_audit.log
touch /var/log/nginx/error.log
touch /var/log/nginx/access.log

# backend가 DB에 저장하는 로그(threat_logs 제외)를 파일로도 남기는 대상
# backend 컨테이너도 같은 ./logs/nginx 폴더를 공유 마운트하므로, 시작 순서와 무관하게
# compose up 시점에 미리 생성해둔다. nginx 자체 로그와 겹치지 않도록 app_ 접두사를 붙인다.
touch /var/log/nginx/app_login.log
touch /var/log/nginx/app_post_request.log
touch /var/log/nginx/app_auth_error.log
touch /var/log/nginx/app_error.log
touch /var/log/nginx/app_admin_action.log

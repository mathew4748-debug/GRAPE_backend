#!/bin/sh
# VM1(보안 레이어) waf 컨테이너 시작 시, 없는 로그 파일만 자동 생성한다.
# mkdir -p, touch 모두 이미 있으면 아무 동작 없이 통과되므로 별도 존재 체크 불필요.
#
# app_*.log(backend가 DB에 남기는 로그의 파일 미러)는 웹 서비스(VM2)의 backend가
# 직접 생성하므로 여기서는 만들지 않는다. 이 컨테이너는 waf/nginx 로그만 담당한다.
set -e

mkdir -p /var/log/modsecurity /var/log/nginx

touch /var/log/modsecurity/modsec_audit.log
touch /var/log/nginx/error.log
touch /var/log/nginx/access.log

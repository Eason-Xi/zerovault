#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
set -a
. ./server.env
set +a
export ZV_REGISTRATION_CODE="$(cat registration-code)"
: "${ZV_REGISTRATION_CODE:?缺少注册邀请码}"
test "${#ZV_REGISTRATION_CODE}" -ge 32
exec ./zv-server

#!/bin/sh
# Container entrypoint: runs uvicorn bound to APP_HOST:APP_PORT (defaults
# 0.0.0.0:8000). Supports `sh` invocation for the `make shell` target.
#
# Author: Nawal Ebnetaib Mohammed (COMP1682)
set -e

# Allow `docker compose run app sh` and `make shell`.
if [ "$#" -gt 0 ]; then
    exec "$@"
fi

: "${APP_HOST:=0.0.0.0}"
: "${APP_PORT:=8000}"

exec python -m uvicorn backend.app.main:app \
    --host "$APP_HOST" \
    --port "$APP_PORT"

#!/bin/sh
set -e
case "$1" in
  migrate)
    # One-shot job with the schema owner's credentials; the api and worker containers never receive them.
    alembic upgrade head
    exec python -m app.db.seed
    ;;
  api)
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers "${API_WORKERS:-2}" \
      --proxy-headers --forwarded-allow-ips "${FORWARDED_ALLOW_IPS:-*}"
    ;;
  worker)
    exec python -m app.scanning.runner
    ;;
  anchor)
    exec python -m app.audit.anchor "$@"
    ;;
  *)
    exec "$@"
    ;;
esac

#!/usr/bin/env bash
# Local development Postgres for the afterglow aggregator tests.
#
# Usage: scripts/dev-postgres.sh start|stop|url
#   start  init (if needed) and start a server; idempotent
#   stop   stop the server
#   url    print the connection URL (export as DATABASE_URL for `cargo test`)
#
# Data lives in target/dev-postgres, port 54329, trust auth, user "afterglow".
# Uses initdb/pg_ctl from PATH, else /opt/homebrew/opt/postgresql@15/bin.
# TODO(docs): mention this script in the README once the aggregator is documented.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="$ROOT/target/dev-postgres"
PORT=54329
USER_NAME=afterglow

if ! command -v pg_ctl >/dev/null 2>&1 || ! command -v initdb >/dev/null 2>&1; then
  export PATH="/opt/homebrew/opt/postgresql@15/bin:$PATH"
fi
command -v pg_ctl >/dev/null 2>&1 || { echo "pg_ctl not found" >&2; exit 1; }

case "${1:-}" in
  start)
    if [ ! -f "$DATA/PG_VERSION" ]; then
      mkdir -p "$DATA"
      initdb -D "$DATA" -U "$USER_NAME" --auth=trust >/dev/null
    fi
    if pg_ctl -D "$DATA" status >/dev/null 2>&1; then
      echo "already running"
    else
      pg_ctl -D "$DATA" -l "$DATA/postgres.log" -o "-p $PORT -k /tmp -c listen_addresses=localhost" -w start >/dev/null
      echo "started"
    fi
    ;;
  stop)
    if pg_ctl -D "$DATA" status >/dev/null 2>&1; then
      pg_ctl -D "$DATA" -m fast -w stop >/dev/null
      echo "stopped"
    else
      echo "not running"
    fi
    ;;
  url)
    echo "postgres://$USER_NAME@localhost:$PORT/postgres"
    ;;
  *)
    echo "usage: $0 start|stop|url" >&2
    exit 2
    ;;
esac

#!/bin/sh
# アプリ用ロール lab_app のパスワードを環境変数から設定する（初回の初期化のときだけ実行される）。
# 値を変える（ローテーションする）ときは LAB_DB_APP_PASSWORD を変えて、DB を作り直すか ALTER ROLE を流す。
set -eu
if [ -z "${LAB_DB_APP_PASSWORD:-}" ]; then
  echo "LAB_DB_APP_PASSWORD is empty; refusing to create lab_app without a password" >&2
  exit 1
fi
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$LAB_DB_APP_PASSWORD" <<'EOSQL'
ALTER ROLE lab_app PASSWORD :'app_pw';
EOSQL

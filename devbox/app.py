#!/usr/bin/env python3
"""教材用の開発アプリ（端末役コンテナ devbox で動く）。

- 開発用 DB（同じ端末上の PostgreSQL）から架空のテスト注文と連携先の一覧を読む。
- 同じ端末上の簡易キャッシュ（lab_cache）に値を書いて読み戻す。
- HTTP はホストの 127.0.0.1 にだけ公開される（docker-compose.yml の ports）。
"""
import json
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import lab_cache
import lab_pg

SERVICE_ID = "jusnity-devport-lab"
LAB_VARIANT = "hardened-solution"

DB = {
    "host": os.environ.get("LAB_DB_HOST", "127.0.0.1"),
    "port": int(os.environ.get("LAB_DB_PORT", "5432")),
    "user": os.environ.get("LAB_DB_USER", "lab_app"),
    "password": os.environ.get("LAB_DB_PASSWORD", ""),
    "database": os.environ.get("LAB_DB_NAME", "lab_devdb"),
}
CACHE_HOST = os.environ.get("LAB_CACHE_HOST", "127.0.0.1")
CACHE_PORT = int(os.environ.get("LAB_CACHE_PORT", "6379"))
CACHE_PASSWORD = os.environ.get("LAB_CACHE_PASSWORD", "")
CACHE_CONF = os.environ.get("LAB_CACHE_CONF", "/app/cache.conf")
HTTP_PORT = int(os.environ.get("LAB_HTTP_PORT", "8080"))
MARKER_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def db_rows(sql: str) -> list[dict]:
    return lab_pg.query(sql=sql, **DB)


def cache_roundtrip(marker: str) -> bool:
    client = lab_cache.CacheClient(CACHE_HOST, CACHE_PORT, CACHE_PASSWORD)
    try:
        if client.command(f"SET lab:check:{marker} {marker}") != "+OK":
            return False
        return client.command(f"GET lab:check:{marker}") == "$" + marker
    finally:
        client.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-devbox"
    sys_version = ""

    def _json(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        url = urlparse(self.path)
        if url.path == "/ready":
            db_ok, cache_ok, orders = False, False, None
            try:
                orders = int(db_rows("SELECT count(*) AS n FROM test_orders")[0]["n"])
                db_ok = True
            except Exception:
                pass
            try:
                cache_ok = cache_roundtrip("ready")
            except Exception:
                pass
            self._json(200, {"service": SERVICE_ID, "variant": LAB_VARIANT, "db_ok": db_ok,
                             "cache_ok": cache_ok, "orders_seeded": orders})
        elif url.path == "/api/orders":
            try:
                rows = db_rows("SELECT order_code, customer_name, item_name, amount_yen FROM test_orders ORDER BY order_code")
            except Exception:
                self._json(503, {"detail": "db_unavailable"})
                return
            self._json(200, {"count": len(rows), "items": rows})
        elif url.path == "/api/partners":
            try:
                rows = db_rows(
                    "SELECT partner_code, partner_label, "
                    "(api_key IS NOT NULL AND api_key <> '') AS has_api_key "
                    "FROM partner_credentials ORDER BY partner_code"
                )
            except Exception:
                self._json(503, {"detail": "db_unavailable"})
                return
            items = [{"partner_code": r["partner_code"], "partner_label": r["partner_label"],
                      "has_api_key": r["has_api_key"] == "t"} for r in rows]
            self._json(200, {"count": len(items), "items": items})
        elif url.path == "/api/cache-check":
            marker = (parse_qs(url.query).get("marker") or [""])[0]
            if not MARKER_RE.match(marker):
                marker = secrets.token_hex(8)
            try:
                ok = cache_roundtrip(marker)
            except Exception:
                ok = False
            self._json(200 if ok else 503, {"ok": ok, "marker": marker})
        else:
            self._json(404, {"detail": "not_found"})


def main() -> None:
    lab_cache.start_server(CACHE_CONF)
    # コンテナの中では 0.0.0.0 で待ち受ける（Docker のポート公開がコンテナの外向きアドレスへ転送するため）。
    # ホスト側の公開先は docker-compose.yml の ports で 127.0.0.1 に限っている。
    httpd = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Handler)
    print(f"[{SERVICE_ID}] http listening on 0.0.0.0:{HTTP_PORT} variant={LAB_VARIANT}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()

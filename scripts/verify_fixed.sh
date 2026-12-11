#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正と正常系を1件ずつ確かめる。
# 各層は別々に検査し、どの層の修正を1つ戻しても、その層の検査で終了コード 1 になる。
# キャッシュの requirepass だけを戻した場合も、アプリの AUTH はエラーを返されるだけで接続は続くため
# [0] は通り、[4b] の AUTH なしコマンドの検査で止まる。
# 検査に使う lab_app のパスワードは、ホストのシェルではなく起動中の devbox コンテナの環境変数から読む
# （.env だけで値を変えた場合も、Compose が渡した値で確かめるため）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21280}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-devport-lab" and d.get("variant")=="hardened-solution" and d.get("db_ok") is True and d.get("cache_ok") is True and d.get("orders_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-devport-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
for svc in devbox db router scanner; do
  [[ -n "$(docker compose ps -q "$svc")" ]] || fail "service '${svc}' is not running in this compose project"
done
APP_DB_PASSWORD="$(docker compose exec -T devbox printenv LAB_DB_PASSWORD 2>/dev/null || true)"
APP_DB_PASSWORD="${APP_DB_PASSWORD%$'\r'}"
[[ -n "$APP_DB_PASSWORD" ]] || fail "could not read LAB_DB_PASSWORD from the devbox container"

echo "=== [0b] Normal path: the development app still reads the DB and uses the cache ==="
curl -fsS -m 5 "${BASE_URL}/api/orders" > "$TMP_DIR/orders.json"
curl -fsS -m 5 "${BASE_URL}/api/partners" > "$TMP_DIR/partners.json"
curl -fsS -m 5 "${BASE_URL}/api/cache-check?marker=chk-${RUN_ID}" > "$TMP_DIR/cache_check.json"
python3 - "$TMP_DIR/orders.json" "$TMP_DIR/partners.json" "$TMP_DIR/cache_check.json" "chk-${RUN_ID}" <<'PY'
import json, sys
orders, partners, cache = (json.load(open(p, encoding="utf-8")) for p in sys.argv[1:4])
if orders.get("count") != 3 or [o.get("customer_name") for o in orders.get("items", [])] != ["山田 太郎", "佐藤 花子", "鈴木 一郎"]:
    sys.exit(f"FAIL: /api/orders unexpected: {orders}")
codes = [p.get("partner_code") for p in partners.get("items", [])]
if partners.get("count") != 3 or codes != ["mall_a", "mall_b", "ship_c"] or not all(p.get("has_api_key") is True for p in partners["items"]):
    sys.exit(f"FAIL: /api/partners unexpected: {partners}")
if cache != {"ok": True, "marker": sys.argv[4]}:
    sys.exit(f"FAIL: /api/cache-check unexpected: {cache}")
print("PASS [0b]: /api/orders (3), /api/partners (3 with dummy keys) and /api/cache-check (fresh marker) work.")
PY

echo "=== [1] Layer 1: DB and cache listen on loopback only inside the developer box ==="
docker compose exec -T devbox python3 - > "$TMP_DIR/listen.json" <<'PY'
import ipaddress, json, socket

def listeners():
    out = []
    for path, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            lines = open(path).read().splitlines()[1:]
        except FileNotFoundError:
            continue
        for ln in lines:
            cols = ln.split()
            if cols[3] != "0A":
                continue
            addr_hex, port_hex = cols[1].split(":")
            raw = bytes.fromhex(addr_hex)
            ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)))
            if v6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            out.append({"addr": str(ip), "port": int(port_hex, 16), "loopback": ip.is_loopback})
    return out

def probe(host, port):
    try:
        socket.create_connection((host, port), timeout=2).close()
        return "connected"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return f"error:{type(e).__name__}"

lan_ip = socket.gethostbyname(socket.gethostname())
print(json.dumps({"lan_ip": lan_ip, "listeners": listeners(),
                  "lan_5432": probe(lan_ip, 5432), "lan_6379": probe(lan_ip, 6379),
                  "lo_5432": probe("127.0.0.1", 5432), "lo_6379": probe("127.0.0.1", 6379)}))
PY
python3 - "$TMP_DIR/listen.json" <<'PY'
import ipaddress, json, sys
d = json.load(open(sys.argv[1]))
if ipaddress.ip_address(d["lan_ip"]).is_loopback:
    sys.exit("FAIL: could not determine the LAN address of devbox")
exposed = sorted({x["port"] for x in d["listeners"] if not x["loopback"]})
loop = sorted({x["port"] for x in d["listeners"] if x["loopback"]})
if exposed != [8080]:
    sys.exit(f"FAIL: only the app port 8080 may listen on non-loopback addresses, got {exposed}")
for port in (5432, 6379):
    if port not in loop:
        sys.exit(f"FAIL: port {port} is not listening on loopback (service missing?) loopback={loop}")
    if d[f"lo_{port}"] != "connected":
        sys.exit(f"FAIL: 127.0.0.1:{port} should accept connections, got {d[f'lo_{port}']}")
    if d[f"lan_{port}"] != "refused":
        sys.exit(f"FAIL: {d['lan_ip']}:{port} should refuse connections, got {d[f'lan_{port}']}")
print(f"PASS [1]: non-loopback listeners={exposed}; 5432/6379 accept on 127.0.0.1 and are refused on {d['lan_ip']}.")
PY

echo "=== [2] Layer 2: the router no longer forwards WAN ports ==="
docker compose exec -T router nginx -t >/dev/null 2>&1 || fail "router nginx config test failed (router must keep running)"
docker compose exec -T router cat /proc/net/tcp /proc/net/tcp6 > "$TMP_DIR/router_tcp.txt" 2>/dev/null || true
python3 - "$TMP_DIR/router_tcp.txt" <<'PY'
import ipaddress, sys
lines = open(sys.argv[1]).read().splitlines()
if not any(l.strip().startswith("sl") for l in lines):
    sys.exit("FAIL: could not read the router's socket table")
bad = []
for ln in lines:
    cols = ln.split()
    if len(cols) < 4 or cols[0] == "sl" or cols[3] != "0A":
        continue
    addr_hex, port_hex = cols[1].split(":")
    raw = bytes.fromhex(addr_hex)
    ip = ipaddress.ip_address(b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4)))
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if not ip.is_loopback:
        bad.append(f"{ip}:{int(port_hex, 16)}")
if bad:
    sys.exit(f"FAIL: router still listens on non-loopback addresses: {bad}")
print("PASS [2a]: the router listens on no non-loopback port.")
PY
# busybox の nc は接続拒否とタイムアウトを区別して表示しないため、理由を明示する psql で接続を試す
scan_connect() {
  docker compose exec -T -e PGCONNECT_TIMEOUT=3 scanner \
    psql "host=$1 port=$2 user=lab_probe dbname=lab_probe sslmode=disable" -w -t -A -c "SELECT 1" 2>&1 || true
}
for port in 15432 16379; do
  out="$(scan_connect router "$port")"
  [[ "$out" == *"Connection refused"* ]] || fail "scanner -> router:${port} should be refused (router reachable but not forwarding), got: ${out}"
done
out="$(scan_connect devbox 5432)"
[[ "$out" == *"could not translate host name"* ]] || fail "scanner should not even resolve devbox (WAN side), got: ${out}"
echo "PASS [2b]: scanner gets 'Connection refused' on router:15432/16379 and cannot resolve devbox."

echo "=== [3] Layer 3: no production-shared values remain in the development DB ==="
if ! docker compose exec -T db pg_dumpall -U postgres --data-only > "$TMP_DIR/dump.sql" 2>"$TMP_DIR/dump.err"; then
  fail "pg_dumpall failed: $(cat "$TMP_DIR/dump.err")"
fi
python3 - "$TMP_DIR/dump.sql" <<'PY'
import hashlib, sys
dump = open(sys.argv[1], encoding="utf-8").read()
for table in ("public.partner_credentials", "public.admin_accounts", "public.test_orders"):
    if f"COPY {table} " not in dump:
        sys.exit(f"FAIL: dump does not contain {table} (dump incomplete?)")
prod_admins = [("demo-prodsalt-a1", "demo-prod-admin-pass-a"), ("demo-prodsalt-b2", "demo-prod-admin-pass-b")]
markers = [
    "demo-prodshared-apikey-mall-a-0001", "demo-prodshared-appid-mall-a-0001",
    "demo-prodshared-apikey-mall-b-0002", "demo-prodshared-appid-mall-b-0002",
    "demo-prodshared-apikey-ship-c-0003", "demo-prodshared-appid-ship-c-0003",
    "demo-prodshared", "demo-prodsalt", "demo-prod-admin-pass",
] + [hashlib.sha256((s + p).encode()).hexdigest() for s, p in prod_admins]
leaked = [m for m in markers if m in dump]
if leaked:
    sys.exit(f"FAIL: production-shared values remain in the development DB: {leaked}")
print(f"PASS [3]: full data dump ({len(dump)} bytes) contains none of the {len(markers)} production markers.")
PY

echo "=== [4] Layer 4: DB and cache reject missing, default and leaked credentials ==="
# 各ログインを、lab_devdb だけでなく postgres・template1・存在しない DB 名でも試す
# （DB ごとに絞った pg_hba.conf で、別の DB に trust が残っていないことも確かめる）。
# 存在しない DB・ロールで「does not exist」が返るのは、認証を通り抜けたことを意味する。
DB_NAMES=(lab_devdb postgres template1 "lab_nodb_${RUN_ID}")
check_pg_denied() {
  local label="$1" user="$2" pw="$3" want="$4" out dbname
  for dbname in "${DB_NAMES[@]}"; do
    if [[ -z "$pw" ]]; then
      out="$(docker compose exec -T -e PGPASSFILE=/dev/null db psql -h 127.0.0.1 -U "$user" -d "$dbname" -w -t -A -c "SELECT 'in-${RUN_ID}'" 2>&1 || true)"
    else
      out="$(docker compose exec -T -e PGPASSFILE=/dev/null -e PGPASSWORD="$pw" db psql -h 127.0.0.1 -U "$user" -d "$dbname" -w -t -A -c "SELECT 'in-${RUN_ID}'" 2>&1 || true)"
    fi
    [[ "$out" != *"in-${RUN_ID}"* ]] || fail "${label} (db=${dbname}): login unexpectedly succeeded"
    [[ "$out" != *"does not exist"* ]] || fail "${label} (db=${dbname}): authentication was bypassed (got: ${out})"
    [[ "$out" == *"$want"* ]] || fail "${label} (db=${dbname}): expected '${want}', got: ${out}"
  done
}
check_pg_denied "postgres without password" postgres "" "no password supplied"
check_pg_denied "postgres with default password" postgres "postgres" "password authentication failed"
check_pg_denied "postgres with random password" postgres "wrong-${RUN_ID}" "password authentication failed"
check_pg_denied "lab_app without password" lab_app "" "no password supplied"
check_pg_denied "lab_app with leaked password" lab_app "lab_app_pass_v1" "password authentication failed"
check_pg_denied "unknown role without password" "lab_ghost_${RUN_ID}" "" "no password supplied"
ok_out="$(docker compose exec -T -e PGPASSWORD="$APP_DB_PASSWORD" db psql -h 127.0.0.1 -U lab_app -d lab_devdb -w -t -A -c "SELECT count(*) FROM test_orders" 2>&1 || true)"
[[ "$ok_out" == "3" ]] || fail "lab_app with the rotated password should log in and read 3 orders, got: ${ok_out}"
echo "PASS [4a]: DB rejects 6 missing/default/leaked/unknown-role logins on 4 databases (24 attempts) over TCP; lab_app works with the rotated password from the devbox environment."

docker compose exec -T -e RUN_ID="$RUN_ID" devbox python3 - > "$TMP_DIR/cache_auth.json" <<'PY'
import json, os, socket

def session(lines):
    s = socket.create_connection(("127.0.0.1", 6379), timeout=3)
    f = s.makefile("rwb")
    out = []
    for line in lines:
        f.write((line + "\r\n").encode()); f.flush()
        out.append(f.readline().decode().rstrip("\r\n"))
    s.close()
    return out

rid = os.environ["RUN_ID"]
unauth = session(["PING", f"CONFIG SET dir /tmp/lab-intruder-{rid}", "GET lab:check:ready", f"SET x-{rid} y"])
leaked = session(["AUTH lab_app_pass_v1", "PING"])
good = session([f"AUTH {os.environ.get('LAB_CACHE_PASSWORD', '')}", "PING", "CONFIG GET dir"])
print(json.dumps({"unauth": unauth, "leaked": leaked, "good": good, "rid": rid}))
PY
python3 - "$TMP_DIR/cache_auth.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
if not all(r.startswith("-NOAUTH") for r in d["unauth"]):
    sys.exit(f"FAIL: cache accepted commands without AUTH: {d['unauth']}")
if not (d["leaked"][0].startswith("-WRONGPASS") and d["leaked"][1].startswith("-NOAUTH")):
    sys.exit(f"FAIL: cache accepted a leaked password: {d['leaked']}")
if d["good"][:2] != ["+OK", "+PONG"] or d["rid"] in d["good"][2]:
    sys.exit(f"FAIL: cache should accept the configured password and keep its config unchanged: {d['good']}")
print("PASS [4b]: cache answers -NOAUTH to 4 unauthenticated commands, rejects the leaked password, and accepts the configured one.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"

"""教材用の簡易キャッシュサーバーとクライアント（標準ライブラリだけで動く）。

キー・値を保持する1行1コマンドのテキスト形式の小さなサーバー。実在の製品とは互換性がなく、
設定ファイル（cache.conf）の書き方だけを一般的なキャッシュサーバーに寄せている。

対応コマンド: PING / AUTH <password> / GET <key> / SET <key> <value> /
              CONFIG GET <name> / CONFIG SET <name> <value> / QUIT
"""
import hmac
import os
import socket
import threading

MAX_LINE = 4096


def load_conf(path: str) -> dict:
    conf = {"bind": ["0.0.0.0"], "port": 6379, "requirepass": ""}
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, _, val = line.partition(" ")
            val = os.path.expandvars(val.strip())
            if key == "bind":
                conf["bind"] = val.split()
            elif key == "port":
                conf["port"] = int(val)
            elif key == "requirepass":
                # 値が空、または環境変数が未設定のまま残った場合は起動しない（無認証で動かさない）
                if not val or "$" in val:
                    raise SystemExit("cache.conf: requirepass is set but its value is empty")
                conf["requirepass"] = val
            else:
                raise SystemExit(f"cache.conf: unknown directive {key!r}")
    if not conf["bind"]:
        raise SystemExit("cache.conf: bind has no address")
    return conf


class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.data: dict[str, str] = {}
        # 設定の書き込みを外部から受け付けてしまう様子を見るための値（ファイルには何も書かない）
        self.config: dict[str, str] = {"dir": "/var/lib/lab-cache", "dbfilename": "dump.dat"}


def _handle(conn: socket.socket, conf: dict, state: _State) -> None:
    conn.settimeout(30)
    authed = not conf["requirepass"]
    f = conn.makefile("rwb")

    def reply(msg: str) -> None:
        f.write((msg + "\r\n").encode("utf-8"))
        f.flush()

    try:
        while True:
            raw = f.readline(MAX_LINE)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            head = line.split(maxsplit=1)
            cmd = head[0].upper()
            if cmd == "QUIT":
                reply("+OK")
                return
            if cmd == "AUTH":
                parts = line.split(maxsplit=1)
                if not conf["requirepass"]:
                    reply("-ERR AUTH called without any password configured")
                elif len(parts) == 2 and hmac.compare_digest(parts[1].encode(), conf["requirepass"].encode()):
                    authed = True
                    reply("+OK")
                else:
                    reply("-WRONGPASS invalid password")
                continue
            if not authed:
                reply("-NOAUTH Authentication required.")
                continue
            if cmd == "PING":
                reply("+PONG")
            elif cmd == "GET":
                parts = line.split()
                if len(parts) != 2:
                    reply("-ERR wrong number of arguments")
                    continue
                with state.lock:
                    val = state.data.get(parts[1])
                reply("$-1" if val is None else "$" + val)
            elif cmd == "SET":
                parts = line.split(maxsplit=2)
                if len(parts) != 3:
                    reply("-ERR wrong number of arguments")
                    continue
                with state.lock:
                    state.data[parts[1]] = parts[2]
                reply("+OK")
            elif cmd == "CONFIG":
                parts = line.split(maxsplit=3)
                sub = parts[1].upper() if len(parts) > 1 else ""
                if sub == "GET" and len(parts) == 3:
                    with state.lock:
                        val = state.config.get(parts[2])
                    reply("$-1" if val is None else "$" + val)
                elif sub == "SET" and len(parts) == 4:
                    with state.lock:
                        state.config[parts[2]] = parts[3]
                    reply("+OK")
                else:
                    reply("-ERR wrong CONFIG usage")
            else:
                reply("-ERR unknown command")
    except (OSError, ValueError):
        return
    finally:
        try:
            f.close()
        except OSError:
            pass
        conn.close()


def start_server(conf_path: str) -> dict:
    conf = load_conf(conf_path)
    state = _State()
    for addr in conf["bind"]:
        family = socket.AF_INET6 if ":" in addr else socket.AF_INET
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        srv.bind((addr, conf["port"]))
        srv.listen(64)

        def accept_loop(s=srv):
            while True:
                c, _ = s.accept()
                threading.Thread(target=_handle, args=(c, conf, state), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        print(f"[lab-cache] listening on {addr}:{conf['port']} auth={'on' if conf['requirepass'] else 'off'}", flush=True)
    return conf


class CacheClient:
    def __init__(self, host: str, port: int, password: str = "", timeout: float = 3.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.f = self.sock.makefile("rwb")
        if password:
            resp = self.command(f"AUTH {password}")
            if resp != "+OK":
                self.close()
                raise PermissionError("cache authentication failed")

    def command(self, line: str) -> str:
        if "\n" in line or "\r" in line:
            raise ValueError("newline is not allowed in a command")
        self.f.write((line + "\r\n").encode("utf-8"))
        self.f.flush()
        resp = self.f.readline(MAX_LINE)
        if not resp:
            raise ConnectionError("cache closed the connection")
        return resp.decode("utf-8", "replace").rstrip("\r\n")

    def close(self) -> None:
        try:
            self.f.close()
        finally:
            self.sock.close()

"""教材用の最小 PostgreSQL クライアント（標準ライブラリだけで動く）。

ラボのイメージを外部パッケージなしで組み立てるために、PostgreSQL の通信手順のうち
「接続・認証（trust / パスワード / MD5 / SCRAM-SHA-256）・単純な問い合わせ」だけを実装している。
本番での利用は想定していない。
"""
import base64
import hashlib
import hmac
import os
import socket
import struct


class PgError(Exception):
    def __init__(self, fields: dict):
        self.fields = fields
        super().__init__(fields.get("M", "postgres error"))

    @property
    def sqlstate(self):
        return self.fields.get("C")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _read_msg(sock: socket.socket) -> tuple[bytes, bytes]:
    kind = _recv_exact(sock, 1)
    length = struct.unpack("!I", _recv_exact(sock, 4))[0]
    return kind, _recv_exact(sock, length - 4)


def _send(sock: socket.socket, kind: bytes, payload: bytes) -> None:
    sock.sendall(kind + struct.pack("!I", len(payload) + 4) + payload)


def _error_fields(body: bytes) -> dict:
    fields = {}
    for part in body.split(b"\x00"):
        if part:
            fields[chr(part[0])] = part[1:].decode("utf-8", "replace")
    return fields


def _authenticate(sock: socket.socket, user: str, password: str) -> None:
    scram = None
    while True:
        kind, body = _read_msg(sock)
        if kind == b"E":
            raise PgError(_error_fields(body))
        if kind == b"Z":
            return
        if kind != b"R":
            continue  # ParameterStatus / BackendKeyData / NoticeResponse
        code = struct.unpack("!I", body[:4])[0]
        if code == 0:
            continue
        if code == 3:
            _send(sock, b"p", password.encode() + b"\x00")
        elif code == 5:
            inner = hashlib.md5(password.encode() + user.encode()).hexdigest()
            outer = "md5" + hashlib.md5(inner.encode() + body[4:8]).hexdigest()
            _send(sock, b"p", outer.encode() + b"\x00")
        elif code == 10:
            if b"SCRAM-SHA-256" not in body[4:].split(b"\x00"):
                raise PgError({"M": "unsupported SASL mechanism"})
            nonce = base64.b64encode(os.urandom(18)).decode()
            first_bare = f"n=,r={nonce}"
            first = ("n,," + first_bare).encode()
            _send(sock, b"p", b"SCRAM-SHA-256\x00" + struct.pack("!I", len(first)) + first)
            scram = (nonce, first_bare)
        elif code == 11:
            if scram is None:
                raise PgError({"M": "unexpected SASL continue"})
            server_first = body[4:].decode()
            attrs = dict(item.split("=", 1) for item in server_first.split(","))
            if not attrs["r"].startswith(scram[0]):
                raise PgError({"M": "SCRAM nonce mismatch"})
            salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(attrs["s"]), int(attrs["i"]))
            client_key = hmac.new(salted, b"Client Key", "sha256").digest()
            stored_key = hashlib.sha256(client_key).digest()
            final_wo_proof = "c=biws,r=" + attrs["r"]
            auth_msg = ",".join((scram[1], server_first, final_wo_proof)).encode()
            signature = hmac.new(stored_key, auth_msg, "sha256").digest()
            proof = bytes(a ^ b for a, b in zip(client_key, signature))
            _send(sock, b"p", (final_wo_proof + ",p=" + base64.b64encode(proof).decode()).encode())
        elif code == 12:
            continue
        else:
            raise PgError({"M": f"unsupported auth request {code}"})


def query(host: str, port: int, user: str, password: str, database: str, sql: str, timeout: float = 5.0) -> list[dict]:
    """1つの SQL を送り、行を dict のリストで返す（値はすべて文字列か None）。"""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        params = b"".join(
            k.encode() + b"\x00" + v.encode() + b"\x00"
            for k, v in (("user", user), ("database", database), ("client_encoding", "UTF8"))
        ) + b"\x00"
        startup = struct.pack("!I", 196608) + params
        sock.sendall(struct.pack("!I", len(startup) + 4) + startup)
        _authenticate(sock, user, password)

        _send(sock, b"Q", sql.encode() + b"\x00")
        cols: list[str] = []
        rows: list[dict] = []
        err = None
        while True:
            kind, body = _read_msg(sock)
            if kind == b"T":
                n = struct.unpack("!H", body[:2])[0]
                pos, cols = 2, []
                for _ in range(n):
                    end = body.index(b"\x00", pos)
                    cols.append(body[pos:end].decode())
                    pos = end + 1 + 18
            elif kind == b"D":
                n = struct.unpack("!H", body[:2])[0]
                pos, row = 2, []
                for _ in range(n):
                    ln = struct.unpack("!i", body[pos:pos + 4])[0]
                    pos += 4
                    if ln == -1:
                        row.append(None)
                    else:
                        row.append(body[pos:pos + ln].decode("utf-8", "replace"))
                        pos += ln
                rows.append(dict(zip(cols, row)))
            elif kind == b"E":
                err = PgError(_error_fields(body))
            elif kind == b"Z":
                break
        try:
            _send(sock, b"X", b"")
        except OSError:
            pass
        if err:
            raise err
        return rows
    finally:
        sock.close()

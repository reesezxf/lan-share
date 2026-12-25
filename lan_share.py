#!/usr/bin/env python3
"""A dependency-free, private-LAN text and file drop for Python 3.9+."""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import sys
import threading
import time
import uuid
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

MIB = 1024 * 1024
IMAGE_PREVIEW_LIMIT = 20 * MIB
MAX_TEXT = 20_000
MAX_ITEMS = 100
SESSION_SECONDS = 12 * 3600
COOKIE = "lan_share_session"
DEFAULT_CODE = "123456"
ID_RE = re.compile(r"[a-f0-9]{32}\Z")


class RequestError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


class RequestBody:
    def __init__(self, stream, length):
        self.stream, self.remaining = stream, length

    def read(self, count):
        block = self.stream.read(min(count, self.remaining))
        self.remaining -= len(block)
        return block


def image_type(header):
    """Recognize raster signatures; never inline HTML/SVG or trust extensions."""
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if header.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if header.startswith(b"BM"):
        return "image/bmp"
    return ""


def local_addresses():
    """Discover addresses locally; never contact an external IP service."""
    addresses = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            address = info[4][0]
            if not ipaddress.ip_address(address).is_loopback:
                addresses.add(address)
    except OSError:
        pass
    return sorted(addresses)


def clean_name(value):
    if not isinstance(value, str):
        raise RequestError(400, "设备名称格式不正确")
    value = "".join(c for c in value.strip() if c.isprintable())
    if not 1 <= len(value) <= 40:
        raise RequestError(400, "设备名称需要 1–40 个字符")
    return value


def clean_filename(value):
    try:
        value = unquote(value or "", encoding="utf-8", errors="strict")
    except (UnicodeError, ValueError):
        raise RequestError(400, "文件名编码不正确")
    value = value.replace("\\", "/").split("/")[-1]
    value = "".join(c for c in value if c.isprintable()).strip().strip(".")
    if not value:
        value = "未命名文件"
    # The display name is metadata only. Files on disk always have random IDs.
    return value[:200]


class Store:
    def __init__(self, root, max_file, max_total, retention):
        self.root = Path(root).resolve()
        self.uploads = self.root / "uploads"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "history.sqlite3"
        self.lock = threading.RLock()
        self.max_file, self.max_total, self.retention = max_file, max_total, retention
        self.pending_bytes = 0
        self.revision = 1
        with self.database() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS items (
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, text TEXT NOT NULL,
                name TEXT NOT NULL, size INTEGER NOT NULL, created REAL NOT NULL,
                sender TEXT NOT NULL, device_id TEXT NOT NULL)""")
        # Recover interrupted uploads; only touch files owned by this application.
        for path in self.uploads.glob("*.part"):
            if ID_RE.fullmatch(path.stem):
                path.unlink(missing_ok=True)
        with self.lock, self.database() as db:
            known = {row["id"] for row in db.execute("SELECT id FROM items WHERE kind='file'")}
            for path in self.uploads.glob("*.bin"):
                if ID_RE.fullmatch(path.stem) and path.stem not in known:
                    path.unlink(missing_ok=True)
            for item_id in known:
                if not self.file_path(item_id).is_file():
                    db.execute("DELETE FROM items WHERE id=?", (item_id,))
        self.prune()

    @contextlib.contextmanager
    def database(self):
        db = sqlite3.connect(str(self.db_path), timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def file_path(self, item_id):
        if not ID_RE.fullmatch(item_id):
            raise RequestError(404, "记录不存在")
        return self.uploads / (item_id + ".bin")

    def _remove(self, db, row):
        if row["kind"] == "file":
            self.file_path(row["id"]).unlink(missing_ok=True)
        db.execute("DELETE FROM items WHERE id=?", (row["id"],))

    def _prune(self, db):
        if not self.retention:
            return
        rows = db.execute("SELECT * FROM items ORDER BY created DESC, rowid DESC").fetchall()
        cutoff, changed = time.time() - self.retention, False
        for index, row in enumerate(rows):
            if row["created"] < cutoff or index >= MAX_ITEMS:
                try:
                    self._remove(db, row)
                    changed = True
                except PermissionError:
                    # Windows may hold an actively downloading file open. Retry later.
                    continue
        if changed:
            self.revision += 1

    def prune(self):
        with self.lock, self.database() as db:
            self._prune(db)

    def snapshot(self, version):
        with self.lock, self.database() as db:
            used = db.execute("SELECT COALESCE(SUM(size), 0) FROM items WHERE kind='file'").fetchone()[0]
            result = {"version": self.revision, "used_bytes": used}
            if str(self.revision) != version:
                # SQLite treats a negative LIMIT as unlimited.
                limit = MAX_ITEMS if self.retention else -1
                result["items"] = [dict(row) for row in db.execute(
                    "SELECT * FROM items ORDER BY created DESC, rowid DESC LIMIT ?", (limit,))]
                for item in result["items"]:
                    item["image_type"] = ""
                    if item["kind"] == "file" and item["size"] <= IMAGE_PREVIEW_LIMIT:
                        try:
                            with self.file_path(item["id"]).open("rb") as handle:
                                item["image_type"] = image_type(handle.read(16))
                        except OSError:
                            pass
            return result

    def _insert(self, db, item_id, kind, text, name, size, session):
        db.execute("INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (item_id, kind, text, name, size, time.time(), session["name"], session["device_id"]))
        self.revision += 1
        self._prune(db)

    def add_text(self, text, session):
        if not isinstance(text, str) or not text.strip():
            raise RequestError(400, "请输入要发送的文字")
        if len(text) > MAX_TEXT:
            raise RequestError(413, "文字最多 20,000 个字符，更多内容请作为文件发送")
        item_id = uuid.uuid4().hex
        with self.lock, self.database() as db:
            self._insert(db, item_id, "text", text, "", len(text.encode("utf-8")), session)
        return item_id

    def reserve(self, size):
        with self.lock, self.database() as db:
            self._prune(db)
            used = db.execute("SELECT COALESCE(SUM(size), 0) FROM items WHERE kind='file'").fetchone()[0]
            if used + self.pending_bytes + size > self.max_total:
                raise RequestError(507, "中转空间不足，请删除一些文件后重试")
            if shutil.disk_usage(self.root).free < size + MIB:
                raise RequestError(507, "运行 Python 的电脑磁盘空间不足")
            self.pending_bytes += size

    def save_file(self, stream, size, name, session):
        self.reserve(size)
        item_id = uuid.uuid4().hex
        partial = self.uploads / (item_id + ".part")
        final = self.file_path(item_id)
        committed = False
        try:
            remaining = size
            with partial.open("xb") as output:
                while remaining:
                    block = stream.read(min(MIB, remaining))
                    if not block:
                        raise RequestError(400, "上传中断，文件未保存，请重新上传")
                    output.write(block)
                    remaining -= len(block)
            with self.lock, self.database() as db:
                partial.replace(final)
                self._insert(db, item_id, "file", "", name, size, session)
            committed = True
            return item_id
        finally:
            with self.lock:
                self.pending_bytes -= size
            partial.unlink(missing_ok=True)
            if not committed:
                final.unlink(missing_ok=True)

    def open_file(self, item_id):
        with self.lock, self.database() as db:
            row = db.execute("SELECT * FROM items WHERE id=? AND kind='file'", (item_id,)).fetchone()
            if not row:
                raise RequestError(404, "文件已删除或已过期")
            try:
                handle = self.file_path(item_id).open("rb")
            except FileNotFoundError:
                raise RequestError(404, "文件已不存在")
            return dict(row), handle

    def delete(self, item_id=None):
        with self.lock, self.database() as db:
            if item_id is None:
                rows = db.execute("SELECT * FROM items").fetchall()
            else:
                self.file_path(item_id)  # Validate ID before any operation.
                rows = db.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchall()
                if not rows:
                    raise RequestError(404, "记录已删除")
            blocked = False
            for row in rows:
                try:
                    self._remove(db, row)
                except PermissionError:
                    blocked = True
            if rows:
                self.revision += 1
        if blocked:
            raise RequestError(409, "部分文件正在下载，其他记录已删除；请稍后重试")


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True
    request_queue_size = 24

    def __init__(self, address, store, code, page, https=False):
        self.store, self.code, self.page, self.https = store, code, page, https
        self.sessions, self.failures = {}, {}
        self.auth_lock = threading.RLock()
        self.slots = threading.BoundedSemaphore(24)
        self.allowed_hosts = {"localhost", socket.gethostname().lower(), "127.0.0.1"}
        self.allowed_hosts.update(local_addresses())
        if address[0] != "0.0.0.0":
            self.allowed_hosts.add(address[0].lower())
        scripts = re.findall(rb"<script>([\s\S]*?)</script>", page)
        hashes = " ".join("'sha256-" + base64.b64encode(hashlib.sha256(s).digest()).decode() + "'" for s in scripts)
        self.csp = ("default-src 'none'; script-src " + hashes + "; style-src 'unsafe-inline'; "
                    "img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; "
                    "form-action 'self'; frame-ancestors 'none'")
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(2)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        print("[提示] 一次连接未完成，请在网页重试。", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    server_version = "LanShare/1.0"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(90)

    def log_message(self, *_):
        pass  # Do not log access codes, filenames, message contents, or cookies.

    def _respond(self, status, body=b"", content_type="application/json; charset=utf-8", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", self.server.csp)
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _reply(self, value, status=200, headers=None):
        self._respond(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), headers=headers)

    def _length(self, maximum):
        if self.headers.get("Transfer-Encoding"):
            raise RequestError(400, "不支持此传输编码")
        values = self.headers.get_all("Content-Length") or []
        if len(values) != 1 or not re.fullmatch(r"\d{1,16}", values[0].strip()):
            raise RequestError(411, "缺少有效的 Content-Length")
        length = int(values[0])
        self._body = RequestBody(self.rfile, length)
        if length > maximum:
            raise RequestError(413, "内容超过大小限制")
        return length

    def _json(self):
        length = self._length(128 * 1024)
        try:
            raw = self._body.read(length)
            if len(raw) != length:
                raise ValueError("incomplete")
            value = json.loads(raw.decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("object required")
            for field in ("text", "code", "name", "device_id"):
                if isinstance(value.get(field), str):
                    value[field].encode("utf-8")
            return value
        except (ValueError, UnicodeError, RecursionError):
            raise RequestError(400, "请求格式不正确")

    def _check_request(self):
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            raise RequestError(400, "Host 不正确")
        try:
            host = urlsplit("//" + hosts[0])
            # Hostname lookup can miss the local IP that accepted this connection.
            local_ip = self.connection.getsockname()[0]
            allowed_hosts = self.server.allowed_hosts | {local_ip}
            if (host.hostname not in allowed_hosts or host.username is not None
                    or host.password is not None or host.path or host.query or host.fragment):
                raise ValueError("host")
            expected_port = self.server.server_port
            default_port = 443 if self.server.https else 80
            if (host.port or default_port) != expected_port:
                raise ValueError("port")
        except ValueError:
            raise RequestError(403, "请使用启动窗口显示的 IP 地址访问")
        if self.command in ("POST", "DELETE"):
            if self.headers.get("X-Transfer-Request") != "1":
                raise RequestError(403, "请从工具网页发起操作")
            origin = self.headers.get("Origin")
            scheme = "https" if self.server.https else "http"
            if origin is not None and origin != scheme + "://" + hosts[0]:
                raise RequestError(403, "不允许跨站请求")

    def _session(self, mutate=False):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie[COOKIE].value if COOKIE in cookie else ""
        except Exception:
            token = ""
        with self.server.auth_lock:
            session = self.server.sessions.get(token)
            if not session or time.time() - session["created"] >= SESSION_SECONDS:
                self.server.sessions.pop(token, None)
                raise RequestError(401, "请先输入访问码，或重新连接")
            if mutate and not hmac.compare_digest(self.headers.get("X-CSRF-Token", "").encode(), session["csrf"].encode()):
                raise RequestError(403, "连接凭证已更新，请刷新网页")
            return token, dict(session)

    def _cookie(self, token, age=SESSION_SECONDS):
        suffix = "; Secure" if self.server.https else ""
        return COOKIE + "=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + str(age) + suffix

    def _login(self):
        data, now = self._json(), time.time()
        address = self.client_address[0]
        with self.server.auth_lock:
            attempts = [t for t in self.server.failures.get(address, []) if now - t < 300]
            self.server.failures[address] = attempts
            if len(attempts) >= 10:
                raise RequestError(429, "尝试次数较多，请 5 分钟后再试")
            supplied = data.get("code")
            if not isinstance(supplied, str) or not hmac.compare_digest(supplied.encode(), self.server.code.encode()):
                attempts.append(now)
                raise RequestError(401, "访问码不正确，请查看 Python 启动窗口")
            name = clean_name(data.get("name", ""))
            device_id = data.get("device_id", "")
            if not isinstance(device_id, str) or not ID_RE.fullmatch(device_id):
                raise RequestError(400, "设备标识不正确，请刷新网页")
            self.server.failures.pop(address, None)
            self.server.sessions = {k: v for k, v in self.server.sessions.items() if now - v["created"] < SESSION_SECONDS}
            if len(self.server.sessions) >= 128:
                raise RequestError(503, "连接数量已达上限，请稍后重试")
            token = secrets.token_urlsafe(32)
            self.server.sessions[token] = {"csrf": secrets.token_urlsafe(32), "created": now,
                                           "name": name, "device_id": device_id}
            session = dict(self.server.sessions[token])
        self._reply(self._session_info(session), headers={"Set-Cookie": self._cookie(token)})

    def _session_info(self, session):
        scheme = "https" if self.server.https else "http"
        bind_host = self.server.server_address[0]
        addresses = local_addresses() if bind_host == "0.0.0.0" else [bind_host]
        return {"csrf": session["csrf"], "name": session["name"], "device_id": session["device_id"],
                "max_file_bytes": self.server.store.max_file, "max_total_bytes": self.server.store.max_total,
                "max_image_preview_bytes": IMAGE_PREVIEW_LIMIT,
                "max_text": MAX_TEXT, "retention_hours": self.server.store.retention / 3600,
                "max_items": MAX_ITEMS if self.server.store.retention else None, "https": self.server.https,
                "share_urls": [f"{scheme}://{address}:{self.server.server_port}" for address in addresses]}

    def _download(self, item_id, preview=False):
        row, handle = self.server.store.open_file(item_id)
        with handle:
            content_type = "application/octet-stream"
            disposition = "attachment"
            if preview:
                if row["size"] > IMAGE_PREVIEW_LIMIT:
                    raise RequestError(413, "图片较大，请下载原文件查看")
                content_type = image_type(handle.read(16))
                handle.seek(0)
                if not content_type:
                    raise RequestError(415, "此文件不支持图片预览，请下载原文件查看")
                disposition = "inline"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(row["size"]))
            self.send_header("Content-Disposition", disposition + "; filename=download; filename*=UTF-8''" + quote(row["name"], safe=""))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "sandbox; default-src 'none'")
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                shutil.copyfileobj(handle, self.wfile, length=MIB)

    def _dispatch(self):
        self._check_request()
        parsed = urlsplit(self.path)
        path = parsed.path
        if self.command in ("GET", "HEAD"):
            if path == "/":
                self._respond(200, self.server.page, "text/html; charset=utf-8")
                return
            if path == "/favicon.ico":
                self._respond(204)
                return
            _, session = self._session()
            if path == "/api/session":
                self._reply(self._session_info(session))
            elif path == "/api/items":
                version = parse_qs(parsed.query).get("version", [""])[0]
                self._reply(self.server.store.snapshot(version))
            elif path.startswith("/api/previews/"):
                self._download(path[len("/api/previews/"):], preview=True)
            elif path.startswith("/api/files/"):
                self._download(path[len("/api/files/"):])
            else:
                raise RequestError(404, "页面不存在")
            return
        if self.command == "POST" and path == "/api/login":
            self._login()
            return
        token, session = self._session(mutate=True)
        if self.command == "POST" and path == "/api/logout":
            with self.server.auth_lock:
                self.server.sessions.pop(token, None)
            self._reply({"ok": True}, headers={"Set-Cookie": self._cookie("", 0)})
        elif self.command == "POST" and path == "/api/profile":
            name = clean_name(self._json().get("name", ""))
            with self.server.auth_lock:
                if token not in self.server.sessions:
                    raise RequestError(401, "请重新连接")
                self.server.sessions[token]["name"] = name
            self._reply({"ok": True, "name": name})
        elif self.command == "POST" and path == "/api/text":
            item_id = self.server.store.add_text(self._json().get("text"), session)
            self._reply({"ok": True, "id": item_id}, 201)
        elif self.command == "POST" and path == "/api/files":
            size = self._length(self.server.store.max_file)
            name = clean_filename(self.headers.get("X-File-Name"))
            item_id = self.server.store.save_file(self._body, size, name, session)
            self._reply({"ok": True, "id": item_id}, 201)
        elif self.command == "DELETE" and path == "/api/items":
            self.server.store.delete()
            self._reply({"ok": True})
        elif self.command == "DELETE" and path.startswith("/api/items/"):
            self.server.store.delete(path[len("/api/items/"):])
            self._reply({"ok": True})
        else:
            raise RequestError(404, "接口不存在")

    def _drain_rejected_body(self):
        # An immediate close with unread inbound bytes can reset the TCP stream on
        # Windows, hiding the JSON error from the browser. Reply first, then allow
        # a bounded, memory-constant drain. No rejected bytes are written to disk.
        body = getattr(self, "_body", None)
        if not body or not body.remaining:
            return
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(0.25)
            deadline = time.monotonic() + 2
            while body.remaining and time.monotonic() < deadline:
                block = self.rfile.read1(min(64 * 1024, body.remaining))
                if not block:
                    break
                body.remaining -= len(block)
        except OSError:
            pass

    def _handle(self):
        self._body = None
        try:
            self._dispatch()
        except RequestError as error:
            self._reply({"error": error.message}, error.status)
            self._drain_rejected_body()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            pass
        except (OSError, sqlite3.Error) as error:
            print("[存储错误] " + str(error), file=sys.stderr)
            self._reply({"error": "存储操作未完成，请检查磁盘空间和文件夹权限"}, 500)

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_DELETE = _handle


def main(argv=None):
    parser = argparse.ArgumentParser(description="轻传：零依赖的局域网文字 / 文件中转站")
    parser.add_argument("--host", default="0.0.0.0", help="监听 IPv4 地址，默认允许局域网访问")
    parser.add_argument("--port", type=int, default=8765)
    code_options = parser.add_mutually_exclusive_group()
    code_options.add_argument("--code", help=f"自定义固定访问码：6–64 位字母、数字、下划线或横线；默认 {DEFAULT_CODE}")
    code_options.add_argument("--random-code", action="store_true", help="本次启动使用随机生成的 8 位数字访问码")
    parser.add_argument("--data-dir", type=Path, default=Path(__file__).resolve().parent / ".lan-share-data")
    parser.add_argument("--max-file-mb", type=int, default=512)
    parser.add_argument("--max-total-mb", type=int, default=2048)
    parser.add_argument("--keep-hours", type=float, default=0, help="记录保留小时数，0 表示永久保留（默认）")
    parser.add_argument("--cert", type=Path, help="可选：HTTPS PEM 证书")
    parser.add_argument("--key", type=Path, help="可选：HTTPS PEM 私钥")
    parser.add_argument("--open", action="store_true", help="启动后打开本机浏览器")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("端口需要在 1–65535 之间")
    if args.max_file_mb <= 0 or args.max_total_mb < args.max_file_mb or not 0 <= args.keep_hours <= 8760:
        parser.error("请检查容量和保留时间：总容量需不小于单文件限制，保留时间为 0–8760 小时")
    if args.code is not None and not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", args.code):
        parser.error("访问码需要 6–64 位字母、数字、下划线或横线")
    if bool(args.cert) != bool(args.key):
        parser.error("--cert 和 --key 需要同时提供")
    page_path = Path(__file__).resolve().with_name("index.html")
    if not page_path.is_file():
        parser.error("缺少 index.html，请完整解压工具包后运行")
    code = f"{secrets.randbelow(100_000_000):08d}" if args.random_code else (
        args.code if args.code is not None else DEFAULT_CODE)
    code_mode = "随机密码" if args.random_code else (
        "自定义固定密码" if args.code is not None else "默认固定密码")
    try:
        # Bind before recovering storage: a second launch on the same port must
        # not touch temporary files belonging to the already running instance.
        server = AppServer((args.host, args.port), None, code, page_path.read_bytes(), https=bool(args.cert))
    except OSError as error:
        print(f"启动失败：{error}\n如果端口被占用，请尝试：python lan_share.py --port 8766", file=sys.stderr)
        return 1
    try:
        store = Store(args.data_dir, args.max_file_mb * MIB, args.max_total_mb * MIB, args.keep_hours * 3600)
        server.store = store
    except (OSError, sqlite3.Error) as error:
        server.server_close()
        print("数据目录无法使用：" + str(error), file=sys.stderr)
        return 1
    if args.cert:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(args.cert), str(args.key))
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        except (OSError, ssl.SSLError) as error:
            server.server_close()
            print("HTTPS 配置失败：" + str(error), file=sys.stderr)
            return 1
    scheme = "https" if args.cert else "http"
    host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    own_url = f"{scheme}://{host}:{args.port}"
    print("\n轻传 · 局域网中转站\n" + "=" * 48)
    print("本机访问：" + own_url)
    if args.host == "0.0.0.0":
        for address in local_addresses():
            print(f"另一台电脑可尝试：{scheme}://{address}:{args.port}")
    print("访问码模式：" + code_mode)
    print("访问码：" + code)
    print(f"单文件上限：{args.max_file_mb} MB；总空间：{args.max_total_mb} MB")
    if args.keep_hours:
        print(f"保留最近 {MAX_ITEMS} 条记录，{args.keep_hours:g} 小时后自动清理。")
    else:
        print("中转记录永久保留。")
    print("数据目录：" + str(store.root))
    print("保持此窗口打开。按 Ctrl+C 停止服务。")
    print("传输方式：" + ("HTTPS（加密）" if args.cert else "HTTP（未加密，仅用于可信局域网）"), flush=True)
    stop = threading.Event()

    def housekeeping():
        while not stop.wait(60):
            try:
                store.prune()
            except (OSError, sqlite3.Error) as error:
                print("[清理提示] " + str(error), file=sys.stderr)

    cleaner = None
    if store.retention:
        cleaner = threading.Thread(target=housekeeping, name="retention-cleanup", daemon=True)
        cleaner.start()
    if args.open:
        try:
            webbrowser.open(own_url)
        except Exception:
            pass
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\n服务已停止。已保存的记录仍在数据目录中。")
    finally:
        stop.set()
        server.server_close()
        if cleaner is not None:
            cleaner.join(timeout=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

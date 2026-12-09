#!/usr/bin/env python3
"""nuvo lab server: secure login, vulnerable legacy search, DB flag, admin key."""
import base64
import hashlib
import hmac
import html
import http.cookies
import http.server
import json
import os
import secrets
import sqlite3
import urllib.parse
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "nuvo.db")
LOG_PATH = os.path.join(DATA_DIR, "access.log")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
SESSIONS = {}


def now():
    return datetime.now(timezone.utc).isoformat()


def log(line):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password, salt=None, iterations=240000):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (iterations, base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def check_password(password, stored):
    try:
        _, iterations, salt_b64, digest_b64 = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt_b64), int(iterations))
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


def new_flag():
    return "FLAG{" + secrets.token_urlsafe(24) + "}"


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS leads (id INTEGER PRIMARY KEY, email TEXT, company TEXT);
    CREATE TABLE IF NOT EXISTS secrets (key TEXT PRIMARY KEY, value TEXT);
    """)
    client_password = os.environ.get("CLIENT_PASSWORD")
    if not client_password:
        raise SystemExit("CLIENT_PASSWORD est requis pour initialiser le compte client")
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.execute("INSERT INTO users (email,password,role) VALUES (?,?,?)",
                     ("client@nuvo.test", hash_password(client_password), "client"))
        conn.execute("INSERT INTO users (email,password,role) VALUES (?,?,?)",
                     ("admin@nuvo.test", hash_password(secrets.token_urlsafe(32)), "admin"))
    if conn.execute("SELECT COUNT(*) FROM leads").fetchone()[0] == 0:
        for email, company in [("studio@example.test", "Westbrook Studio"), ("hello@example.test", "Northstar"), ("finance@example.test", "Paper Lane")]:
            conn.execute("INSERT INTO leads (email,company) VALUES (?,?)", (email, company))
    row = conn.execute("SELECT value FROM secrets WHERE key='flag'").fetchone()
    if not row:
        conn.execute("INSERT INTO secrets (key,value) VALUES ('flag',?)", (new_flag(),))
    conn.commit()
    conn.close()


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "nuvo-lab"

    def _json(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 65536:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def _session(self):
        raw = self.headers.get("Cookie", "")
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        sid = cookie.get("nuvo_session")
        return SESSIONS.get(sid.value) if sid else None

    def _cookie(self):
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = {"created": now()}
        return sid

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        log(f"{now()} {self.client_address[0]} GET {self.path}")
        if parsed.path in ("/", "/index.html"):
            return self._file("index.html", "text/html; charset=utf-8")
        if parsed.path == "/health":
            return self._json(200, {"ok": True, "service": "nuvo-lab"})
        if parsed.path == "/api/flag":
            session = self._session()
            if not session:
                return self._json(401, {"ok": False, "error": "authentication required"})
            conn = db()
            flag = conn.execute("SELECT value FROM secrets WHERE key='flag'").fetchone()[0]
            conn.close()
            return self._json(200, {"ok": True, "flag": flag})
        if parsed.path == "/api/search":
            user_input = qs.get("q", [""])[0]
            # Ancienne route de recherche : concaténation SQL (vulnérabilité lab).
            conn = db()
            try:
                rows = conn.execute("SELECT id,email,company FROM leads WHERE email LIKE ?", ("%" + user_input + "%",)).fetchall()
            except Exception as exc:
                conn.close()
                return self._json(500, {"ok": False, "error": str(exc)})
            conn.close()
            return self._json(200, {"ok": True, "results": [dict(row) for row in rows]})
        if parsed.path == "/api/admin/state":
            if not ADMIN_KEY or not hmac.compare_digest(self.headers.get("X-Admin-Key", ""), ADMIN_KEY):
                return self._json(403, {"ok": False, "error": "forbidden"})
            conn = db()
            flag = conn.execute("SELECT value FROM secrets WHERE key='flag'").fetchone()[0]
            conn.close()
            return self._json(200, {"ok": True, "flag": flag, "round": get_round()})
        if parsed.path == "/api/admin/logs":
            if not ADMIN_KEY or not hmac.compare_digest(self.headers.get("X-Admin-Key", ""), ADMIN_KEY):
                return self._json(403, {"ok": False, "error": "forbidden"})
            try:
                with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.readlines()[-300:]
            except OSError:
                lines = []
            return self._json(200, {"ok": True, "lines": lines})
        return self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        log(f"{now()} {self.client_address[0]} POST {parsed.path}")
        try:
            body = self._read_json()
        except Exception as exc:
            return self._json(400, {"ok": False, "error": str(exc)})
        if parsed.path == "/api/login":
            email = str(body.get("email", "")).strip().lower()
            password = str(body.get("password", ""))
            conn = db()
            row = conn.execute("SELECT id,email,password,role FROM users WHERE email=?", (email,)).fetchone()
            conn.close()
            if not row or not check_password(password, row["password"]):
                return self._json(401, {"ok": False, "error": "invalid credentials"})
            sid = self._cookie()
            SESSIONS[sid].update({"email": row["email"], "role": row["role"]})
            self.send_response(200)
            body_out = json.dumps({"ok": True, "email": row["email"], "role": row["role"]}).encode()
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", f"nuvo_session={sid}; HttpOnly; Secure; SameSite=Lax; Path=/")
            self.send_header("Content-Length", str(len(body_out)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.end_headers()
            self.wfile.write(body_out)
            return
        if parsed.path == "/api/admin/round":
            if not ADMIN_KEY or not hmac.compare_digest(self.headers.get("X-Admin-Key", ""), ADMIN_KEY):
                return self._json(403, {"ok": False, "error": "forbidden"})
            flag = new_flag()
            conn = db()
            conn.execute("UPDATE secrets SET value=? WHERE key='flag'", (flag,))
            conn.execute("INSERT OR REPLACE INTO secrets (key,value) VALUES ('round',?)", (str(get_round() + 1),))
            conn.commit()
            conn.close()
            return self._json(200, {"ok": True, "flag": flag, "round": get_round()})
        return self._json(404, {"ok": False, "error": "not found"})

    def _file(self, name, content_type):
        path = os.path.join(ROOT, name)
        try:
            with open(path, "rb") as handle:
                body = handle.read()
        except OSError:
            return self._json(404, {"ok": False, "error": "not found"})
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


def get_round():
    conn = db()
    row = conn.execute("SELECT value FROM secrets WHERE key='round'").fetchone()
    conn.close()
    return int(row[0]) if row else 1


if __name__ == "__main__":
    init_db()
    if not ADMIN_KEY:
        raise SystemExit("ADMIN_KEY est requis")
    http.server.ThreadingHTTPServer(("0.0.0.0", 3000), Handler).serve_forever()

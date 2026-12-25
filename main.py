import os
import sqlite3
import hashlib
import hmac
import base64
import json
import io
import secrets
import time
import re
import smtplib
import ssl
from email.message import EmailMessage
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from html import escape

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "wingstrack.db"
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
SECRET_KEY = os.getenv("SECRET_KEY", "")
TOKEN_TTL = 12 * 60 * 60
RESET_TTL = 15 * 60
EMAIL_TOKEN_TTL = 30 * 60


def normalize_email(value: str) -> str:
    value = (value or "").strip().lower()
    if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise HTTPException(status_code=400, detail="Enter a valid email address")
    return value


def send_email(to_address: str, subject: str, body: str) -> None:
    host = os.getenv("SMTP_HOST", "").strip()
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    from_address = os.getenv("SMTP_FROM_EMAIL", "").strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    use_tls = os.getenv("SMTP_USE_TLS", "true").lower() in ("1", "true", "yes", "on")
    use_ssl = os.getenv("SMTP_USE_SSL", "false").lower() in ("1", "true", "yes", "on")
    if not host or not from_address:
        raise RuntimeError("Email delivery is not configured. Set SMTP_HOST and SMTP_FROM_EMAIL.")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_address
    msg["To"] = to_address
    msg.set_content(body)
    context = ssl.create_default_context()
    if use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as server:
            if username:
                server.login(username, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as server:
            server.ehlo()
            if use_tls:
                server.starttls(context=context)
                server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(msg)


def create_recovery_token(con, username: str, email: str, purpose: str, request_ip: str = "") -> str:
    raw = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode()).hexdigest()
    ttl = EMAIL_TOKEN_TTL if purpose == "verify_email" else RESET_TTL
    now = datetime.now(timezone.utc)
    con.execute("UPDATE recovery_tokens SET used_at=? WHERE username=? AND purpose=? AND used_at IS NULL", (now.isoformat(), username, purpose))
    con.execute("INSERT INTO recovery_tokens(token_hash,username,email,purpose,expires_at,used_at,created_at,request_ip) VALUES(?,?,?,?,?,?,?,?)",
                (token_hash, username, email, purpose, int(now.timestamp()) + ttl, None, now.isoformat(), request_ip[:64]))
    return raw


def recovery_url(request: Request, token: str) -> str:
    base = os.getenv("APP_BASE_URL", "").strip().rstrip("/")
    if not base:
        base = str(request.base_url).rstrip("/")
    return f"{base}/?reset_token={token}"


def enforce_recovery_rate(con, email: str, request_ip: str) -> None:
    since = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    email_count = con.execute("SELECT COUNT(*) FROM recovery_tokens WHERE email=? AND created_at>=?", (email, since)).fetchone()[0]
    ip_count = con.execute("SELECT COUNT(*) FROM recovery_tokens WHERE request_ip=? AND created_at>=?", (request_ip[:64], since)).fetchone()[0] if request_ip else 0
    if email_count >= 5 or ip_count >= 15:
        raise HTTPException(status_code=429, detail="Too many recovery requests. Please try again later.")

app = FastAPI(title="WingsTrack", version="3.14.0", description="Intelligent Baggage Connection & Tracking System")

class CompatRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)

class PGResult:
    def __init__(self, cur): self.cur = cur; self.rowcount = cur.rowcount
    def fetchone(self):
        row = self.cur.fetchone()
        return CompatRow(row) if row is not None else None
    def fetchall(self): return [CompatRow(x) for x in self.cur.fetchall()]

class PGConnection:
    def __init__(self, conn): self.conn = conn
    def execute(self, sql, params=()):
        sql = sql.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
        sql = sql.replace("?", "%s")
        cur = self.conn.execute(sql, params)
        return PGResult(cur)
    def executemany(self, sql, seq):
        sql = sql.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY").replace("?", "%s")
        cur = self.conn.cursor(); cur.executemany(sql, seq); return PGResult(cur)
    def __enter__(self): return self
    def __exit__(self, typ, val, tb):
        if typ: self.conn.rollback()
        else: self.conn.commit()
        self.conn.close()

@contextmanager
def db():
    if DATABASE_URL:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as e:
            raise RuntimeError("Install psycopg[binary] to use PostgreSQL") from e
        conn = PGConnection(psycopg.connect(DATABASE_URL, row_factory=dict_row))
    else:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.conn.commit() if isinstance(conn, PGConnection) else conn.commit()
    except Exception:
        conn.conn.rollback() if isinstance(conn, PGConnection) else conn.rollback()
        raise
    finally:
        conn.conn.close() if isinstance(conn, PGConnection) else conn.close()

def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return base64.urlsafe_b64encode(salt).decode() + "$" + base64.urlsafe_b64encode(digest).decode()

def verify_password(password: str, stored: str) -> bool:
    try:
        salt_s, digest_s = stored.split("$", 1)
        salt = base64.urlsafe_b64decode(salt_s.encode())
        expected = base64.urlsafe_b64decode(digest_s.encode())
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
        return hmac.compare_digest(actual, expected)
    except Exception: return False

def issue_token(user: dict) -> str:
    expires = int(time.time()) + TOKEN_TTL
    session_id = secrets.token_urlsafe(24)
    payload = {"sub": user["username"], "role": user["role"], "exp": expires, "jti": session_id}
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()
    with db() as con:
        con.execute("INSERT INTO auth_sessions(session_id,username,expires_at,revoked,created_at) VALUES(?,?,?,?,?)",
                    (session_id, user["username"], expires, 0, datetime.now(timezone.utc).isoformat()))
    return body + "." + sig

def read_token(token: str):
    try:
        body, signature = token.split(".", 1)
        expected = hmac.new(SECRET_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected): return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload.get("exp", 0) < time.time() or not payload.get("jti"): return None
        with db() as con:
            row = con.execute("SELECT id,username,role,active,email,email_verified FROM users WHERE username=?", (payload["sub"],)).fetchone()
            session = con.execute("SELECT session_id FROM auth_sessions WHERE session_id=? AND username=? AND revoked=0 AND expires_at>=?",
                                  (payload["jti"], payload["sub"], int(time.time()))).fetchone()
        if not row or not row["active"] or not session: return None
        result = dict(row)
        result["session_id"] = payload["jti"]
        return result
    except Exception: return None

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Operator', active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', email_verified INTEGER NOT NULL DEFAULT 0
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
            action TEXT NOT NULL, path TEXT NOT NULL, method TEXT NOT NULL,
            status_code INTEGER NOT NULL, created_at TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS auth_sessions (
            session_id TEXT PRIMARY KEY, username TEXT NOT NULL,
            expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS recovery_tokens (
            token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL,
            purpose TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at TEXT,
            created_at TEXT NOT NULL, request_ip TEXT NOT NULL DEFAULT ''
        )""")
        if isinstance(con, PGConnection):
            user_columns = {r["column_name"] for r in con.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name='users'").fetchall()}
        else:
            user_columns = {r["name"] for r in con.execute("PRAGMA table_info(users)").fetchall()}
        if "email" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
        if "email_verified" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique ON users(LOWER(email)) WHERE email <> ''")
        con.execute("""CREATE TABLE IF NOT EXISTS flights (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flight_no TEXT NOT NULL, destination TEXT NOT NULL,
            departure TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Scheduled'
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS bags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tag TEXT UNIQUE NOT NULL, passenger TEXT DEFAULT '',
            origin TEXT DEFAULT '', onward_flight TEXT DEFAULT '',
            connection_deadline TEXT DEFAULT '', status TEXT DEFAULT 'In Transit',
            last_location TEXT DEFAULT 'Transfer Area',
            risk TEXT DEFAULT 'LOW', updated_at TEXT NOT NULL
        )""")
        # Additive migration: retain existing baggage records and add task ownership.
        if isinstance(con, PGConnection):
            bag_columns = {r["column_name"] for r in con.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name='bags'").fetchall()}
        else:
            bag_columns = {r["name"] for r in con.execute("PRAGMA table_info(bags)").fetchall()}
        if "assigned_to" not in bag_columns:
            con.execute("ALTER TABLE bags ADD COLUMN assigned_to TEXT NOT NULL DEFAULT ''")
        # Additive connection-decision fields; existing baggage records are preserved.
        connection_columns = {
            "inbound_arrival_at": "TEXT NOT NULL DEFAULT ''",
            "mct_minutes": "INTEGER NOT NULL DEFAULT 60",
            "connection_slack_minutes": "INTEGER",
            "risk_reason": "TEXT NOT NULL DEFAULT 'Connection details not assessed yet'",
            "recommended_action": "TEXT NOT NULL DEFAULT 'Confirm inbound arrival and onward flight details'",
        }
        for column, definition in connection_columns.items():
            if column not in bag_columns:
                con.execute(f"ALTER TABLE bags ADD COLUMN {column} {definition}")
        bag_rule_columns = {
            "transfer_airport": "TEXT NOT NULL DEFAULT ''",
            "airline": "TEXT NOT NULL DEFAULT ''",
            "connection_type": "TEXT NOT NULL DEFAULT 'International-to-International'",
            "mct_rule_id": "INTEGER",
            "fallback_mct_minutes": "INTEGER NOT NULL DEFAULT 60",
        }
        for column, definition in bag_rule_columns.items():
            if column not in bag_columns:
                con.execute(f"ALTER TABLE bags ADD COLUMN {column} {definition}")
        con.execute("""CREATE TABLE IF NOT EXISTS mct_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            airport_code TEXT NOT NULL,
            airline TEXT NOT NULL DEFAULT '*',
            connection_type TEXT NOT NULL,
            mct_minutes INTEGER NOT NULL CHECK(mct_minutes BETWEEN 15 AND 240),
            active INTEGER NOT NULL DEFAULT 1,
            created_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(airport_code, airline, connection_type)
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bag_tag TEXT NOT NULL, location TEXT NOT NULL,
            event TEXT NOT NULL, scanned_at TEXT NOT NULL,
            event_id TEXT NOT NULL DEFAULT ''
        )""")
        # Additive migration: preserve existing scan history while enabling
        # safe retries for camera scans and offline queue synchronization.
        if isinstance(con, PGConnection):
            scan_columns = {r["column_name"] for r in con.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name='scans'").fetchall()}
        else:
            scan_columns = {r["name"] for r in con.execute("PRAGMA table_info(scans)").fetchall()}
        if "event_id" not in scan_columns:
            con.execute("ALTER TABLE scans ADD COLUMN event_id TEXT NOT NULL DEFAULT ''")
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_scans_event_id_unique ON scans(event_id) WHERE event_id <> ''")
        con.execute("""CREATE TABLE IF NOT EXISTS bag_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT, bag_tag TEXT NOT NULL,
            event_type TEXT NOT NULL, description TEXT NOT NULL,
            location TEXT DEFAULT '', actor TEXT DEFAULT '', created_at TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bag_tag TEXT NOT NULL, severity TEXT NOT NULL,
            message TEXT NOT NULL, created_at TEXT NOT NULL,
            resolved INTEGER NOT NULL DEFAULT 0
        )""")
        if con.execute("SELECT COUNT(*) FROM flights").fetchone()[0] == 0:
            now = datetime.now(timezone.utc)
            flights = [
                ("ET302", "Nairobi", (now + timedelta(minutes=55)).isoformat(), "Boarding"),
                ("ET920", "London", (now + timedelta(minutes=110)).isoformat(), "Scheduled"),
                ("ET612", "Dubai", (now + timedelta(minutes=35)).isoformat(), "Boarding"),
                ("ET840", "Johannesburg", (now + timedelta(minutes=180)).isoformat(), "Scheduled"),
            ]
            con.executemany("INSERT INTO flights(flight_no,destination,departure,status) VALUES(?,?,?,?)", flights)
        if con.execute("SELECT COUNT(*) FROM bags").fetchone()[0] == 0:
            now = datetime.now(timezone.utc)
            samples = [
                ("ET123456789", "Demo Passenger 01", "Bahir Dar", "ET302", (now+timedelta(minutes=42)).isoformat(), "In Transit", "Transfer Belt 2", "HIGH"),
                ("ET123456790", "Demo Passenger 02", "Gondar", "ET920", (now+timedelta(minutes=95)).isoformat(), "Matched", "Sorting Area A", "LOW"),
                ("ET123456791", "Demo Passenger 03", "Mekelle", "ET612", (now+timedelta(minutes=25)).isoformat(), "In Transit", "Transfer Belt 1", "HIGH"),
                ("ET123456792", "Demo Passenger 04", "Hawassa", "ET840", (now+timedelta(minutes=160)).isoformat(), "Matched", "Transfer Area", "LOW"),
                ("ET123456793", "Demo Passenger 05", "Dire Dawa", "ET302", (now+timedelta(minutes=48)).isoformat(), "Awaiting Scan", "Arrival Hall", "MEDIUM"),
            ]
            con.executemany("""INSERT INTO bags(tag,passenger,origin,onward_flight,connection_deadline,status,last_location,risk,updated_at)
                               VALUES(?,?,?,?,?,?,?,?,?)""",
                            [(*x, now.isoformat()) for x in samples])
            for tag, loc, event in [
                ("ET123456789", "Transfer Belt 2", "Bag received at transfer"),
                ("ET123456790", "Sorting Area A", "Matched to onward flight"),
                ("ET123456791", "Transfer Belt 1", "Connection risk detected"),
            ]:
                con.execute("INSERT INTO scans(bag_tag,location,event,scanned_at) VALUES(?,?,?,?)",
                            (tag, loc, event, now.isoformat()))
            con.execute("INSERT INTO alerts(bag_tag,severity,message,created_at) VALUES(?,?,?,?)",
                        ("ET123456789", "HIGH", "Tight connection: immediate handling required", now.isoformat()))
            con.execute("INSERT INTO alerts(bag_tag,severity,message,created_at) VALUES(?,?,?,?)",
                        ("ET123456791", "HIGH", "Bag may miss onward flight ET612", now.isoformat()))

    admin_name = os.getenv("ADMIN_USERNAME", "").strip()
    admin_password = os.getenv("ADMIN_PASSWORD", "")
    if admin_name and len(admin_password) >= 12:
        with db() as con:
            existing = con.execute("SELECT id FROM users WHERE username=?", (admin_name,)).fetchone()
            if not existing:
                con.execute("INSERT INTO users(username,password_hash,role,active,created_at) VALUES(?,?,?,?,?)",
                            (admin_name, hash_password(admin_password), "Admin", 1, datetime.now(timezone.utc).isoformat()))

@app.on_event("startup")
def startup():
    if len(SECRET_KEY) < 32:
        raise RuntimeError("SECRET_KEY must be configured and contain at least 32 characters")
    admin_name = os.getenv("ADMIN_USERNAME", "").strip()
    admin_password = os.getenv("ADMIN_PASSWORD", "")
    if admin_name and admin_password and len(admin_password) < 12:
        raise RuntimeError("ADMIN_PASSWORD must contain at least 12 characters")
    init_db()
    with db() as con:
        active_admin = con.execute("SELECT id FROM users WHERE role='Admin' AND active=1 LIMIT 1").fetchone()
    if not active_admin:
        raise RuntimeError("No active Admin account exists. Set ADMIN_USERNAME and ADMIN_PASSWORD (at least 12 characters) to create the first administrator.")

@app.middleware("http")
async def authenticate_and_audit(request: Request, call_next):
    path = request.url.path
    method = request.method.upper()
    public_auth_paths = {
        "/api/auth/login", "/api/auth/forgot-username", "/api/auth/forgot-password",
        "/api/auth/reset-password", "/api/auth/verify-email"
    }
    if not path.startswith("/api/") or path in public_auth_paths:
        return await call_next(request)
    auth = request.headers.get("authorization", "")
    user = read_token(auth[7:]) if auth.lower().startswith("bearer ") else None
    if not user:
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    request.state.user = user
    request.state.session_id = user.get("session_id")
    role = user["role"]
    valid_roles = ("Admin", "Supervisor", "Operator")
    if role not in valid_roles:
        return JSONResponse({"detail": "Invalid account role"}, status_code=403)

    # User accounts and audit records are strictly administrator-only.
    if path == "/api/auth/logout":
        allowed = True
    elif path == "/api/auth/email":
        allowed = True
    elif path.startswith("/api/users") or path.startswith("/api/audit"):
        allowed = role == "Admin"
    elif path == "/api/operators" or path.startswith("/api/mct-rules"):
        allowed = role in ("Admin", "Supervisor")
    elif method in ("POST", "PUT", "PATCH", "DELETE"):
        # Supervisors coordinate exceptions and risk decisions; frontline
        # operators can perform only the normal baggage-handling actions.
        supervisor_actions = (
            path == "/api/risk/recalculate"
            or path == "/api/operators"
            or path.startswith("/api/mct-rules")
            or path.endswith("/resolve")
            or path.endswith("/prioritise")
            or path.endswith("/assign-operator")
        )
        operator_actions = (
            path == "/api/bags"
            or path == "/api/scans"
            or (path.startswith("/api/bags/") and path.endswith(("/assign-flight", "/transfer-confirm", "/loading-verify")))
        )
        if supervisor_actions:
            allowed = role in ("Admin", "Supervisor")
        elif operator_actions:
            allowed = role in valid_roles
        else:
            allowed = role == "Admin"
    else:
        # Operational read-only information is shared across the three roles.
        allowed = True

    if not allowed:
        return JSONResponse({"detail": "Insufficient role permissions"}, status_code=403)
    # Operators may only open or change baggage assigned to their own account.
    if role == "Operator" and path.startswith("/api/bags/"):
        parts = path.strip("/").split("/")
        if len(parts) >= 3:
            bag_tag = parts[2]
            with db() as con:
                assigned = con.execute("SELECT assigned_to FROM bags WHERE tag=?", (bag_tag,)).fetchone()
            if not assigned or assigned["assigned_to"] != user["username"]:
                return JSONResponse({"detail": "This bag is not assigned to your operator account"}, status_code=403)
    response = await call_next(request)
    if method in ("POST", "PUT", "PATCH", "DELETE") and response.status_code < 400:
        try:
            with db() as con:
                con.execute("INSERT INTO audit_logs(username,action,path,method,status_code,created_at) VALUES(?,?,?,?,?,?)",
                            (user["username"], path, path, method, response.status_code, datetime.now(timezone.utc).isoformat()))
        except Exception:
            pass
    return response

class LoginInput(BaseModel):
    username: str
    password: str

class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=60)
    password: str = Field(min_length=12, max_length=200)
    email: str = Field(min_length=5, max_length=254)
    role: str = "Operator"

class EmailInput(BaseModel):
    email: str = Field(min_length=5, max_length=254)

class MyEmailInput(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    current_password: str = Field(min_length=1, max_length=200)

class RecoveryInput(BaseModel):
    email: str = Field(min_length=5, max_length=254)

class PasswordResetInput(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=12, max_length=200)

class BagCreate(BaseModel):
    tag: str = Field(min_length=3, max_length=40)
    passenger: str = Field(default="", max_length=120)
    origin: str = Field(default="", max_length=120)
    onward_flight: str = Field(default="", max_length=20)
    connection_deadline: str = Field(default="", max_length=80)
    inbound_arrival_at: str = Field(default="", max_length=80)
    mct_minutes: int = Field(default=60, ge=15, le=240)
    transfer_airport: str = Field(default="", max_length=8)
    airline: str = Field(default="", max_length=80)
    connection_type: str = Field(default="International-to-International", max_length=60)
    last_location: str = Field(default="Transfer Area", max_length=120)

class MCTRuleCreate(BaseModel):
    airport_code: str = Field(min_length=3, max_length=8)
    airline: str = Field(default="*", max_length=80)
    connection_type: str = Field(min_length=3, max_length=60)
    mct_minutes: int = Field(ge=15, le=240)

class MCTRuleUpdate(BaseModel):
    mct_minutes: int | None = Field(default=None, ge=15, le=240)
    active: bool | None = None

class ScanCreate(BaseModel):
    bag_tag: str = Field(min_length=3, max_length=40)
    location: str = Field(min_length=1, max_length=120)
    event: str = Field(default="Bag scanned", min_length=1, max_length=120)
    event_id: str = Field(default="", max_length=80)

class OperatorAssignment(BaseModel):
    username: str = Field(min_length=3, max_length=60)


@app.post("/api/auth/login")
def login(data: LoginInput):
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (data.username.strip(),)).fetchone()
    if not row or not row["active"] or not verify_password(data.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    user = dict(row)
    return {"access_token": issue_token(user), "token_type": "bearer", "user": {"username": user["username"], "role": user["role"], "email": user.get("email", ""), "email_verified": bool(user.get("email_verified", 0))}}

@app.get("/api/auth/me")
def whoami(request: Request):
    user = request.state.user
    return {"username": user["username"], "role": user["role"], "email": user.get("email", ""), "email_verified": bool(user.get("email_verified", 0))}

@app.post("/api/auth/logout")
def logout(request: Request):
    session_id = getattr(request.state, "session_id", None)
    if session_id:
        with db() as con:
            con.execute("UPDATE auth_sessions SET revoked=1 WHERE session_id=?", (session_id,))
    return {"message": "Signed out successfully"}

@app.post("/api/auth/email")
def set_my_recovery_email(data: MyEmailInput, request: Request):
    email = normalize_email(data.email)
    username = request.state.user["username"]
    with db() as con:
        current = con.execute("SELECT password_hash FROM users WHERE username=?", (username,)).fetchone()
        if not current or not verify_password(data.current_password, current["password_hash"]):
            raise HTTPException(status_code=401, detail="Current password is incorrect")
        duplicate = con.execute("SELECT id FROM users WHERE LOWER(email)=? AND username<>?", (email, username)).fetchone()
        if duplicate:
            raise HTTPException(status_code=409, detail="This email address is already assigned to another account")
        con.execute("UPDATE users SET email=?,email_verified=0 WHERE username=?", (email, username))
        token = create_recovery_token(con, username, email, "verify_email", request.client.host if request.client else "")
    url = (os.getenv("APP_BASE_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/")) + "/api/auth/verify-email?token=" + token
    try:
        send_email(email, "Verify your WingsTrack recovery email", "To verify this email address for your WingsTrack account, open this one-time link within 30 minutes:\n\n" + url + "\n\nIf you did not request this, ignore this message.")
    except Exception as exc:
        print("WingsTrack email verification delivery failed:", str(exc))
        raise HTTPException(status_code=503, detail="Email could not be sent. Ask the administrator to check the email service settings, then try again.")
    return {"message": "Verification link sent. Check your email inbox."}

@app.post("/api/auth/forgot-username")
def forgot_username(data: RecoveryInput, request: Request):
    email = normalize_email(data.email)
    ip = request.client.host if request.client else ""
    with db() as con:
        enforce_recovery_rate(con, email, ip)
        row = con.execute("SELECT username FROM users WHERE LOWER(email)=? AND email_verified=1 AND active=1", (email,)).fetchone()
        if row:
            username = row["username"]
            # Record a one-time recovery event for rate limiting; no password data is stored.
            marker = create_recovery_token(con, username, email, "username_recovery", ip)
        else:
            username = None
    if username:
        try:
            send_email(email, "Your WingsTrack username", "Your WingsTrack username is: " + username + "\n\nIf you did not request this, you can ignore this message.")
        except Exception as exc:
            print("WingsTrack username recovery delivery failed:", str(exc))
    return {"message": "If this address is verified on an active account, recovery instructions have been sent."}

@app.post("/api/auth/forgot-password")
def forgot_password(data: RecoveryInput, request: Request):
    email = normalize_email(data.email)
    ip = request.client.host if request.client else ""
    with db() as con:
        enforce_recovery_rate(con, email, ip)
        row = con.execute("SELECT username FROM users WHERE LOWER(email)=? AND email_verified=1 AND active=1", (email,)).fetchone()
        token = create_recovery_token(con, row["username"], email, "reset_password", ip) if row else None
    if token:
        try:
            send_email(email, "Reset your WingsTrack password", "A password reset was requested for your WingsTrack account. This link expires in 15 minutes and works once only:\n\n" + recovery_url(request, token) + "\n\nIf you did not request this, ignore this message. Your password will not change.")
        except Exception as exc:
            print("WingsTrack password reset delivery failed:", str(exc))
    return {"message": "If this address is verified on an active account, password reset instructions have been sent."}

@app.post("/api/auth/reset-password")
def reset_password(data: PasswordResetInput):
    token_hash = hashlib.sha256(data.token.encode()).hexdigest()
    now = int(time.time())
    with db() as con:
        row = con.execute("SELECT username FROM recovery_tokens WHERE token_hash=? AND purpose='reset_password' AND used_at IS NULL AND expires_at>=?", (token_hash, now)).fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="This reset link is invalid, expired, or already used")
        username = row["username"]
        used_at = datetime.now(timezone.utc).isoformat()
        claimed = con.execute("UPDATE recovery_tokens SET used_at=? WHERE token_hash=? AND purpose='reset_password' AND used_at IS NULL AND expires_at>=?", (used_at, token_hash, now))
        if claimed.rowcount != 1:
            raise HTTPException(status_code=400, detail="This reset link is invalid, expired, or already used")
        con.execute("UPDATE users SET password_hash=? WHERE username=?", (hash_password(data.new_password), username))
        con.execute("UPDATE auth_sessions SET revoked=1 WHERE username=?", (username,))
        con.execute("INSERT INTO audit_logs(username,action,path,method,status_code,created_at) VALUES(?,?,?,?,?,?)",
                    (username, "Password reset by verified email", "/api/auth/reset-password", "POST", 200, datetime.now(timezone.utc).isoformat()))
    return {"message": "Password changed successfully. Please sign in with your new password."}

@app.get("/api/auth/verify-email")
def verify_email(token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = int(time.time())
    with db() as con:
        row = con.execute("SELECT username,email FROM recovery_tokens WHERE token_hash=? AND purpose='verify_email' AND used_at IS NULL AND expires_at>=?", (token_hash, now)).fetchone()
        if not row:
            return HTMLResponse("<h2>Verification link is invalid or expired.</h2><p>Sign in and request a new verification email.</p>", status_code=400)
        con.execute("UPDATE users SET email_verified=1 WHERE username=? AND LOWER(email)=?", (row["username"], row["email"].lower()))
        con.execute("UPDATE recovery_tokens SET used_at=? WHERE token_hash=?", (datetime.now(timezone.utc).isoformat(), token_hash))
        con.execute("INSERT INTO audit_logs(username,action,path,method,status_code,created_at) VALUES(?,?,?,?,?,?)",
                    (row["username"], "Recovery email verified", "/api/auth/verify-email", "GET", 200, datetime.now(timezone.utc).isoformat()))
    return HTMLResponse("<html><body style='font:16px Arial;padding:32px;color:#17324b'><h2>WingsTrack email verified</h2><p>Your recovery email is now verified. You can close this page and sign in.</p></body></html>")

@app.get("/api/users")
def users_list():
    with db() as con:
        rows = con.execute("SELECT id,username,role,active,created_at,email,email_verified FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]

@app.post("/api/users")
def users_create(data: UserCreate, request: Request):
    if data.role not in ("Admin", "Supervisor", "Operator"):
        raise HTTPException(status_code=400, detail="Invalid role")
    email = normalize_email(data.email)
    username = data.username.strip()
    try:
        with db() as con:
            duplicate = con.execute("SELECT id FROM users WHERE LOWER(email)=?", (email,)).fetchone()
            if duplicate:
                raise HTTPException(status_code=409, detail="This email address is already assigned to another account")
            con.execute("INSERT INTO users(username,password_hash,role,active,created_at,email,email_verified) VALUES(?,?,?,?,?,?,?)",
                        (username, hash_password(data.password), data.role, 1, datetime.now(timezone.utc).isoformat(), email, 0))
            token = create_recovery_token(con, username, email, "verify_email", request.client.host if request.client else "")
        verify_url = (os.getenv("APP_BASE_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/")) + "/api/auth/verify-email?token=" + token
        try:
            send_email(email, "Verify your WingsTrack account email", "Your WingsTrack account has been created. Verify this email address within 30 minutes:\n\n" + verify_url)
            email_message = "Verification email sent. The user must verify it before password recovery is available."
        except Exception as exc:
            print("WingsTrack new-user verification delivery failed:", str(exc))
            email_message = "User created, but verification email was not sent. Check SMTP settings and ask the user to submit their recovery email again."
        return {"message": "User created", "username": username, "role": data.role, "email_message": email_message}
    except HTTPException:
        raise
    except Exception as exc:
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(status_code=409, detail="Username or email already exists")
        raise

@app.patch("/api/users/{user_id}/email")
def users_set_email(user_id: int, data: EmailInput, request: Request):
    email = normalize_email(data.email)
    with db() as con:
        target = con.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        if target["username"] == request.state.user["username"]:
            raise HTTPException(status_code=400, detail="Use the Account recovery email panel to update your own email")
        duplicate = con.execute("SELECT id FROM users WHERE LOWER(email)=? AND id<>?", (email, user_id)).fetchone()
        if duplicate:
            raise HTTPException(status_code=409, detail="This email address is already assigned to another account")
        con.execute("UPDATE users SET email=?,email_verified=0 WHERE id=?", (email, user_id))
        token = create_recovery_token(con, target["username"], email, "verify_email", request.client.host if request.client else "")
    verify_url = (os.getenv("APP_BASE_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/")) + "/api/auth/verify-email?token=" + token
    try:
        send_email(email, "Verify your WingsTrack recovery email", "Verify this email address within 30 minutes:\n\n" + verify_url)
    except Exception as exc:
        print("WingsTrack email update delivery failed:", str(exc))
        raise HTTPException(status_code=503, detail="Email could not be sent. Check SMTP settings and try again.")
    return {"message": "Verification email sent."}

@app.patch("/api/users/{user_id}/active")
def users_set_active(user_id: int, active: bool):
    with db() as con:
        target = con.execute("SELECT username,role FROM users WHERE id=?", (user_id,)).fetchone()
        if not target: raise HTTPException(status_code=404, detail="User not found")
        if target["role"] == "Admin" and not active:
            admins = con.execute("SELECT COUNT(*) FROM users WHERE role='Admin' AND active=1").fetchone()[0]
            if admins <= 1: raise HTTPException(status_code=400, detail="Cannot disable the last active Admin")
        con.execute("UPDATE users SET active=? WHERE id=?", (1 if active else 0, user_id))
    return {"message": "User status updated", "active": active}

@app.get("/api/operators")
def list_operators():
    with db() as con:
        rows = con.execute("SELECT username FROM users WHERE role='Operator' AND active=1 ORDER BY username").fetchall()
    return [dict(r) for r in rows]

@app.get("/api/audit")
def audit_logs(limit: int = 100):
    limit = max(1, min(limit, 500))
    with db() as con:
        rows = con.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/history")
def unified_history(request: Request, limit: int = 150):
    """Return one chronological activity stream without exposing admin audit data to other roles."""
    limit = max(1, min(limit, 300))
    role = request.state.user["role"]
    username = request.state.user["username"]
    with db() as con:
        if role == "Operator":
            rows = con.execute("""SELECT h.bag_tag, h.event_type, h.description, h.location,
                                      h.actor, h.created_at
                               FROM bag_history h JOIN bags b ON b.tag=h.bag_tag
                               WHERE b.assigned_to=? ORDER BY h.id DESC LIMIT ?""",
                               (username, limit)).fetchall()
        else:
            rows = con.execute("""SELECT bag_tag, event_type, description, location, actor, created_at
                               FROM bag_history ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
        items = [{"category": "Baggage", "bag_tag": r["bag_tag"],
                  "event": r["event_type"], "description": r["description"],
                  "location": r["location"], "actor": r["actor"],
                  "created_at": r["created_at"]} for r in rows]
        if role == "Admin":
            audits = con.execute("SELECT username, action, method, status_code, created_at FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            items.extend({"category": "System", "bag_tag": "—", "event": "SYSTEM ACTION",
                          "description": r["action"], "location": r["method"],
                          "actor": r["username"], "status": r["status_code"],
                          "created_at": r["created_at"]} for r in audits)
    items.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
    return items[:limit]

class FlightAssignment(BaseModel):
    flight_no: str = Field(min_length=2, max_length=20)

class TransferConfirmation(BaseModel):
    location: str = Field(default="Transfer Area", max_length=120)
    note: str = Field(default="Transfer confirmed", max_length=250)

class LoadingVerification(BaseModel):
    location: str = Field(default="Aircraft Loading", max_length=120)
    note: str = Field(default="Loading verified", max_length=250)

def add_history(con, bag_tag: str, event_type: str, description: str, location: str = ""):
    actor = "system"
    con.execute("INSERT INTO bag_history(bag_tag,event_type,description,location,actor,created_at) VALUES(?,?,?,?,?,?)",
                (bag_tag, event_type, description, location, actor, datetime.now(timezone.utc).isoformat()))

@app.post("/api/bags/{bag_tag}/assign-flight")
def assign_flight(bag_tag: str, data: FlightAssignment):
    now = datetime.now(timezone.utc).isoformat()
    with db() as con:
        bag = con.execute("SELECT id FROM bags WHERE tag=?", (bag_tag,)).fetchone()
        if not bag: raise HTTPException(status_code=404, detail="Bag tag not found")
        flight = con.execute("SELECT flight_no FROM flights WHERE flight_no=?", (data.flight_no.strip(),)).fetchone()
        if not flight: raise HTTPException(status_code=404, detail="Flight not found in schedule")
        con.execute("UPDATE bags SET onward_flight=?,status='Matched',updated_at=? WHERE tag=?", (data.flight_no.strip(), now, bag_tag))
        con.execute("INSERT INTO scans(bag_tag,location,event,scanned_at) VALUES(?,?,?,?)", (bag_tag,"Flight Assignment",f"Assigned to {data.flight_no.strip()}",now))
        add_history(con, bag_tag, "FLIGHT_ASSIGNED", f"Assigned to onward flight {data.flight_no.strip()}", "Flight Assignment")
    return {"message":"Flight assigned", "bag_tag":bag_tag, "flight_no":data.flight_no.strip()}

@app.post("/api/bags/{bag_tag}/assign-operator")
def assign_operator(bag_tag: str, data: OperatorAssignment):
    with db() as con:
        operator = con.execute("SELECT username FROM users WHERE username=? AND role='Operator' AND active=1", (data.username.strip(),)).fetchone()
        if not operator:
            raise HTTPException(status_code=404, detail="Active Operator account not found")
        bag = con.execute("SELECT id FROM bags WHERE tag=?", (bag_tag,)).fetchone()
        if not bag:
            raise HTTPException(status_code=404, detail="Bag tag not found")
        con.execute("UPDATE bags SET assigned_to=?,updated_at=? WHERE tag=?",
                    (data.username.strip(), datetime.now(timezone.utc).isoformat(), bag_tag))
        add_history(con, bag_tag, "OPERATOR_ASSIGNED", f"Assigned to operator {data.username.strip()}", "Operations assignment")
    return {"message": "Bag assigned to operator", "bag_tag": bag_tag, "username": data.username.strip()}

@app.post("/api/bags/{bag_tag}/transfer-confirm")
def confirm_transfer(bag_tag: str, data: TransferConfirmation):
    now = datetime.now(timezone.utc).isoformat()
    with db() as con:
        bag = con.execute("SELECT id FROM bags WHERE tag=?", (bag_tag,)).fetchone()
        if not bag: raise HTTPException(status_code=404, detail="Bag tag not found")
        con.execute("UPDATE bags SET status='Transfer Confirmed',last_location=?,updated_at=? WHERE tag=?", (data.location,now,bag_tag))
        con.execute("INSERT INTO scans(bag_tag,location,event,scanned_at) VALUES(?,?,?,?)", (bag_tag,data.location,data.note,now))
        add_history(con,bag_tag,"TRANSFER_CONFIRMED",data.note,data.location)
    return {"message":"Transfer confirmed", "bag_tag":bag_tag}

@app.post("/api/bags/{bag_tag}/loading-verify")
def verify_loading(bag_tag: str, data: LoadingVerification):
    now = datetime.now(timezone.utc).isoformat()
    with db() as con:
        bag = con.execute("SELECT id,onward_flight FROM bags WHERE tag=?", (bag_tag,)).fetchone()
        if not bag: raise HTTPException(status_code=404, detail="Bag tag not found")
        if not bag["onward_flight"]: raise HTTPException(status_code=400, detail="Assign an onward flight before loading")
        con.execute("UPDATE bags SET status='Loaded',last_location=?,updated_at=? WHERE tag=?", (data.location,now,bag_tag))
        con.execute("INSERT INTO scans(bag_tag,location,event,scanned_at) VALUES(?,?,?,?)", (bag_tag,data.location,data.note,now))
        add_history(con,bag_tag,"LOADING_VERIFIED",f"{data.note} · Flight {bag['onward_flight']}",data.location)
    return {"message":"Loading verified", "bag_tag":bag_tag, "status":"Loaded"}

@app.get("/api/bags/{bag_tag}/history")
def bag_history(bag_tag: str):
    with db() as con:
        bag=con.execute("SELECT tag,status,last_location,onward_flight FROM bags WHERE tag=?",(bag_tag,)).fetchone()
        if not bag: raise HTTPException(status_code=404,detail="Bag tag not found")
        rows=con.execute("SELECT event_type,description,location,actor,created_at FROM bag_history WHERE bag_tag=? ORDER BY id",(bag_tag,)).fetchall()
        scans=con.execute("SELECT event,location,scanned_at FROM scans WHERE bag_tag=? ORDER BY id",(bag_tag,)).fetchall()
    timeline=[{"event_type":"SCAN","description":r["event"],"location":r["location"],"created_at":r["scanned_at"]} for r in scans]
    timeline += [dict(r) for r in rows]
    timeline.sort(key=lambda x:x.get("created_at", ""))
    return {"bag":dict(bag),"timeline":timeline}

@app.get("/api/bags/{bag_tag}/qr")
def bag_qr(bag_tag: str):
    with db() as con:
        bag=con.execute("SELECT tag FROM bags WHERE tag=?",(bag_tag,)).fetchone()
    if not bag: raise HTTPException(status_code=404,detail="Bag tag not found")
    try:
        import qrcode
        from qrcode.image.svg import SvgPathImage
        img=qrcode.make(bag_tag,image_factory=SvgPathImage,box_size=8,border=3)
        out=io.BytesIO(); img.save(out)
        return Response(content=out.getvalue(),media_type="image/svg+xml",headers={"Content-Disposition":f'inline; filename="{bag_tag}.svg"'})
    except ImportError:
        raise HTTPException(status_code=503,detail="QR generation dependency is unavailable")

@app.get("/", response_class=HTMLResponse)
def home():
    return HTML

@app.get("/health")
def health():
    """Readiness check: report healthy only when the configured database responds."""
    engine = "postgresql" if DATABASE_URL else "sqlite"
    try:
        with db() as con:
            con.execute("SELECT 1").fetchone()
        return {"status": "ok", "service": "WingsTrack", "database": "connected", "database_engine": engine}
    except Exception:
        # Keep connection strings, hostnames and driver errors out of public health output.
        raise HTTPException(status_code=503, detail={
            "status": "unavailable",
            "service": "WingsTrack",
            "database": "disconnected",
        })

@app.get("/api/overview")
def overview(request: Request):
    with db() as con:
        if request.state.user["role"] == "Operator":
            username = request.state.user["username"]
            total = con.execute("SELECT COUNT(*) FROM bags WHERE assigned_to=?", (username,)).fetchone()[0]
            matched = con.execute("SELECT COUNT(*) FROM bags WHERE assigned_to=? AND status='Matched'", (username,)).fetchone()[0]
            high = con.execute("SELECT COUNT(*) FROM bags WHERE assigned_to=? AND risk='HIGH'", (username,)).fetchone()[0]
            active = con.execute("SELECT COUNT(*) FROM alerts a JOIN bags b ON b.tag=a.bag_tag WHERE b.assigned_to=? AND a.resolved=0", (username,)).fetchone()[0]
        else:
            total = con.execute("SELECT COUNT(*) FROM bags").fetchone()[0]
            matched = con.execute("SELECT COUNT(*) FROM bags WHERE status='Matched'").fetchone()[0]
            high = con.execute("SELECT COUNT(*) FROM bags WHERE risk='HIGH'").fetchone()[0]
            active = con.execute("SELECT COUNT(*) FROM alerts WHERE resolved=0").fetchone()[0]
        return {"total_bags": total, "matched_bags": matched, "high_risk": high,
                "active_alerts": active, "match_rate": round((matched/total*100) if total else 0, 1)}

@app.get("/api/bags")
def list_bags(request: Request, q: str = ""):
    with db() as con:
        if request.state.user["role"] == "Operator":
            username = request.state.user["username"]
            if q:
                rows = con.execute("""SELECT * FROM bags WHERE assigned_to=? AND
                                      (tag LIKE ? OR passenger LIKE ? OR onward_flight LIKE ?) ORDER BY id DESC""",
                                   (username, f"%{q}%", f"%{q}%", f"%{q}%")).fetchall()
            else:
                rows = con.execute("SELECT * FROM bags WHERE assigned_to=? ORDER BY id DESC", (username,)).fetchall()
        elif q:
            rows = con.execute("""SELECT * FROM bags WHERE tag LIKE ? OR passenger LIKE ?
                                  OR onward_flight LIKE ? ORDER BY id DESC""",
                               (f"%{q}%", f"%{q}%", f"%{q}%")).fetchall()
        else:
            rows = con.execute("SELECT * FROM bags ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

def find_mct_rule(con, airport_code: str, airline: str, connection_type: str):
    airport = (airport_code or "").strip().upper()
    carrier = (airline or "").strip().casefold()
    kind = (connection_type or "").strip().casefold()
    if not airport or not kind:
        return None
    rows = con.execute("SELECT * FROM mct_rules WHERE active=1 AND UPPER(airport_code)=? AND LOWER(connection_type)=? AND (airline='*' OR LOWER(airline)=?)",
                       (airport, kind, carrier)).fetchall()
    if not rows:
        return None
    # Prefer airline-specific rules over the airport-wide wildcard.
    rows = sorted((dict(r) for r in rows), key=lambda r: (r["airline"] == "*", r["id"]))
    return rows[0]

@app.get("/api/mct-rules")
def list_mct_rules():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT * FROM mct_rules ORDER BY airport_code,airline,connection_type").fetchall()]

@app.post("/api/mct-rules")
def create_mct_rule(data: MCTRuleCreate, request: Request):
    airport = data.airport_code.strip().upper()
    airline = data.airline.strip() or "*"
    kind = data.connection_type.strip()
    now = datetime.now(timezone.utc).isoformat()
    try:
        with db() as con:
            con.execute("INSERT INTO mct_rules(airport_code,airline,connection_type,mct_minutes,active,created_by,created_at,updated_at) VALUES(?,?,?,?,1,?,?,?)",
                        (airport, airline, kind, data.mct_minutes, request.state.user["username"], now, now))
            rule = con.execute("SELECT * FROM mct_rules WHERE airport_code=? AND airline=? AND connection_type=?", (airport, airline, kind)).fetchone()
        return dict(rule)
    except Exception as exc:
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(status_code=409, detail="A rule already exists for this airport, airline and connection type. Edit or reactivate it instead.")
        raise

@app.patch("/api/mct-rules/{rule_id}")
def update_mct_rule(rule_id: int, data: MCTRuleUpdate):
    updates=[]; values=[]
    if data.mct_minutes is not None:
        updates.append("mct_minutes=?"); values.append(data.mct_minutes)
    if data.active is not None:
        updates.append("active=?"); values.append(1 if data.active else 0)
    if not updates:
        raise HTTPException(status_code=400, detail="Provide MCT minutes or active status")
    updates.append("updated_at=?"); values.append(datetime.now(timezone.utc).isoformat()); values.append(rule_id)
    with db() as con:
        cur=con.execute("UPDATE mct_rules SET "+", ".join(updates)+" WHERE id=?", tuple(values))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="MCT rule not found")
        return dict(con.execute("SELECT * FROM mct_rules WHERE id=?", (rule_id,)).fetchone())

@app.post("/api/bags")
def create_bag(bag: BagCreate, request: Request):
    now = datetime.now(timezone.utc).isoformat()
    assigned_to = request.state.user["username"] if request.state.user["role"] == "Operator" else ""
    try:
        with db() as con:
            rule = find_mct_rule(con, bag.transfer_airport, bag.airline, bag.connection_type)
            effective_mct = int(rule["mct_minutes"]) if rule else bag.mct_minutes
            con.execute("""INSERT INTO bags(tag,passenger,origin,onward_flight,connection_deadline,
                            last_location,updated_at,assigned_to,inbound_arrival_at,mct_minutes,
                            transfer_airport,airline,connection_type,mct_rule_id,fallback_mct_minutes)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (bag.tag.strip(), bag.passenger, bag.origin, bag.onward_flight,
                         bag.connection_deadline, bag.last_location, now, assigned_to,
                         bag.inbound_arrival_at.strip(), effective_mct, bag.transfer_airport.strip().upper(),
                         bag.airline.strip(), bag.connection_type.strip(), rule["id"] if rule else None, bag.mct_minutes))
            add_history(con, bag.tag.strip(), "BAG_REGISTERED", "Bag registered in WingsTrack" + (f" using MCT rule {rule['id']} ({effective_mct} min)" if rule else " using manually entered MCT"), bag.last_location)
        return {"message": "Bag registered", "tag": bag.tag, "mct_minutes": effective_mct, "mct_rule_id": rule["id"] if rule else None}
    except Exception as exc:
        if isinstance(exc, sqlite3.IntegrityError) or "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            raise HTTPException(status_code=409, detail="This bag tag already exists")
        raise

@app.post("/api/scans")
def add_scan(scan: ScanCreate, request: Request):
    now = datetime.now(timezone.utc).isoformat()
    event_id = scan.event_id.strip()
    with db() as con:
        bag = con.execute("SELECT id,assigned_to FROM bags WHERE tag=?", (scan.bag_tag.strip(),)).fetchone()
        if not bag:
            raise HTTPException(status_code=404, detail="Bag tag not found")
        if request.state.user["role"] == "Operator" and bag["assigned_to"] != request.state.user["username"]:
            raise HTTPException(status_code=403, detail="This bag is not assigned to your operator account")
        if event_id:
            existing = con.execute("SELECT id,bag_tag FROM scans WHERE event_id=?", (event_id,)).fetchone()
            if existing:
                if existing["bag_tag"] != scan.bag_tag.strip():
                    raise HTTPException(status_code=409, detail="Scan event ID has already been used for another bag")
                return {"message": "Scan already recorded", "duplicate": True, "scan_id": existing["id"]}
        cur = con.execute("INSERT INTO scans(bag_tag,location,event,scanned_at,event_id) VALUES(?,?,?,?,?) ON CONFLICT(event_id) WHERE event_id <> '' DO NOTHING",
                          (scan.bag_tag.strip(), scan.location.strip(), scan.event.strip(), now, event_id))
        if cur.rowcount == 0:
            existing = con.execute("SELECT id,bag_tag FROM scans WHERE event_id=?", (event_id,)).fetchone()
            if existing and existing["bag_tag"] == scan.bag_tag.strip():
                return {"message": "Scan already recorded", "duplicate": True, "scan_id": existing["id"]}
            raise HTTPException(status_code=409, detail="Scan event ID has already been used")
        con.execute("UPDATE bags SET last_location=?, updated_at=? WHERE tag=?",
                    (scan.location.strip(), now, scan.bag_tag.strip()))
        add_history(con, scan.bag_tag.strip(), "SCAN", scan.event.strip(), scan.location.strip())
        saved = con.execute("SELECT id FROM scans WHERE event_id=?", (event_id,)).fetchone() if event_id else None
    return {"message": "Scan recorded", "duplicate": False, "scan_id": saved["id"] if saved else None}

@app.get("/api/scans")
def list_scans(request: Request):
    with db() as con:
        if request.state.user["role"] == "Operator":
            rows = con.execute("""SELECT s.* FROM scans s JOIN bags b ON b.tag=s.bag_tag
                                  WHERE b.assigned_to=? ORDER BY s.id DESC LIMIT 100""",
                               (request.state.user["username"],)).fetchall()
        else:
            rows = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 100").fetchall()
        return [dict(r) for r in rows]

@app.get("/api/flights")
def list_flights():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT * FROM flights ORDER BY departure").fetchall()]

@app.get("/api/alerts")
def list_alerts(request: Request):
    with db() as con:
        if request.state.user["role"] == "Operator":
            rows = con.execute("""SELECT a.* FROM alerts a JOIN bags b ON b.tag=a.bag_tag
                                  WHERE a.resolved=0 AND b.assigned_to=? ORDER BY a.id DESC""",
                               (request.state.user["username"],)).fetchall()
        else:
            rows = con.execute("SELECT * FROM alerts WHERE resolved=0 ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

@app.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int):
    with db() as con:
        cur = con.execute("UPDATE alerts SET resolved=1 WHERE id=?", (alert_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert resolved"}

def parse_operational_time(value: str):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def assess_connection(bag, flight, now):
    """Explainable prototype decision; timestamps without offsets are treated as UTC."""
    status = (bag["status"] or "").strip().lower()
    if status in ("loaded", "flight departed", "completed"):
        return "LOW", None, "Bag loading is verified; connection handling is complete.", "No further handling action unless a later exception is recorded."
    if not flight:
        return "MEDIUM", None, "Onward flight was not found in the schedule; a reliable connection calculation is not possible.", "Assign or correct the onward flight and confirm its departure time."
    departure = parse_operational_time(flight["departure"])
    arrival = parse_operational_time(bag["inbound_arrival_at"])
    if not departure:
        return "MEDIUM", None, "The onward flight departure time is missing or invalid.", "Update the onward flight schedule with a valid departure time (UTC)."
    mins_to_departure = (departure - now).total_seconds() / 60
    if not arrival:
        if mins_to_departure <= 15:
            risk = "HIGH"
        elif mins_to_departure <= 30:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        return risk, None, f"Provisional assessment only: inbound arrival time is missing; {max(0, round(mins_to_departure))} minutes remain until departure.", "Record the inbound arrival time to calculate connection feasibility; expedite handling if departure is near."
    mct = int(bag["mct_minutes"] or 60)
    planned = (departure - arrival).total_seconds() / 60
    slack = int(round(planned - mct))
    if mins_to_departure < 0:
        risk = "HIGH"
        reason = f"Onward flight departure passed {abs(int(mins_to_departure))} minutes ago and bag is not marked Loaded."
        action = "Escalate immediately; verify whether the bag missed the flight and initiate tracing/rebooking workflow."
    elif planned < 0:
        risk = "HIGH"
        reason = "Recorded inbound arrival is later than the onward flight departure."
        action = "Correct the flight/arrival data or escalate as an infeasible connection."
    elif slack < 0:
        risk = "HIGH"
        reason = f"Scheduled connection is {int(round(planned))} minutes, below the {mct}-minute MCT by {abs(slack)} minutes."
        action = "Escalate to the transfer supervisor; the scheduled connection is below the configured MCT."
    elif slack <= 15 or mins_to_departure <= 15:
        risk = "HIGH"
        reason = f"Only {slack} minutes of connection buffer remain after the {mct}-minute MCT; {max(0, int(mins_to_departure))} minutes until departure."
        action = "Prioritise this bag for immediate transfer and loading; notify the supervisor."
    elif slack <= 30 or mins_to_departure <= 30:
        risk = "MEDIUM"
        reason = f"Connection buffer is {slack} minutes after MCT; {max(0, int(mins_to_departure))} minutes until departure."
        action = "Monitor closely and prioritise scanning/transfer before lower-risk bags."
    else:
        risk = "LOW"
        reason = f"Connection has {slack} minutes of buffer after the {mct}-minute MCT; {int(mins_to_departure)} minutes until departure."
        action = "Continue normal handling and keep scan milestones up to date."
    return risk, slack, reason, action


@app.post("/api/risk/recalculate")
def recalculate_risk():
    now = datetime.now(timezone.utc)
    changed = 0
    assessed = 0
    high = medium = low = 0
    with db() as con:
        bags = con.execute("SELECT * FROM bags").fetchall()
        for bag in bags:
            matched_rule = find_mct_rule(con, bag["transfer_airport"], bag["airline"], bag["connection_type"])
            effective_mct = int(matched_rule["mct_minutes"]) if matched_rule else (int(bag["fallback_mct_minutes"] or 60) if bag["mct_rule_id"] else int(bag["mct_minutes"] or 60))
            effective_rule_id = matched_rule["id"] if matched_rule else None
            if int(bag["mct_minutes"] or 60) != effective_mct or bag["mct_rule_id"] != effective_rule_id:
                con.execute("UPDATE bags SET mct_minutes=?,mct_rule_id=? WHERE tag=?", (effective_mct, effective_rule_id, bag["tag"]))
                bag = dict(bag); bag["mct_minutes"] = effective_mct; bag["mct_rule_id"] = effective_rule_id
            flight = con.execute("SELECT departure FROM flights WHERE flight_no=?",
                                 (bag["onward_flight"],)).fetchone() if bag["onward_flight"] else None
            risk, slack, reason, action = assess_connection(bag, flight, now)
            assessed += 1
            if risk == "HIGH": high += 1
            elif risk == "MEDIUM": medium += 1
            else: low += 1
            if risk != bag["risk"] or reason != bag["risk_reason"] or slack != bag["connection_slack_minutes"]:
                changed += 1
                con.execute("""UPDATE bags SET risk=?,risk_reason=?,recommended_action=?,
                              connection_slack_minutes=?,updated_at=? WHERE tag=?""",
                            (risk, reason, action, slack, now.isoformat(), bag["tag"]))
            if risk in ("HIGH", "MEDIUM"):
                active = con.execute("SELECT id FROM alerts WHERE bag_tag=? AND resolved=0 ORDER BY id DESC LIMIT 1",
                                     (bag["tag"],)).fetchone()
                if active:
                    con.execute("UPDATE alerts SET severity=?,message=?,created_at=? WHERE id=?",
                                (risk, reason, now.isoformat(), active["id"]))
                else:
                    con.execute("INSERT INTO alerts(bag_tag,severity,message,created_at) VALUES(?,?,?,?)",
                                (bag["tag"], risk, reason, now.isoformat()))
    return {"message": "Intelligent connection assessment complete", "assessed_bags": assessed,
            "updated_bags": changed, "high_risk": high, "medium_risk": medium, "low_risk": low,
            "method": "MCT-based where inbound arrival data exists; otherwise provisional time-to-departure assessment."}

@app.post("/api/bags/{bag_tag}/prioritise")
def prioritise_bag(bag_tag: str):
    now = datetime.now(timezone.utc).isoformat()
    with db() as con:
        bag = con.execute("SELECT * FROM bags WHERE tag=?", (bag_tag,)).fetchone()
        if not bag:
            raise HTTPException(status_code=404, detail="Bag tag not found")
        con.execute("UPDATE bags SET risk='HIGH', updated_at=? WHERE tag=?", (now, bag_tag))
        con.execute("INSERT INTO alerts(bag_tag,severity,message,created_at) VALUES(?,?,?,?)",
                    (bag_tag, "HIGH", "Manually prioritised by operations staff", now))
    return {"message": "Bag prioritised", "bag_tag": bag_tag}

HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WingsTrack | Baggage Operations</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#F4F7FB;--surface:#FFFFFF;--surface2:#F8FAFD;--navy:#102438;--navy2:#1B3045;--ink:#253449;--muted:#718096;--line:#E4EAF1;--blue:#1687C9;--blue-soft:#EAF5FC;--gold:#B69A62;--red:#D94B55;--red-bg:#FFF0F1;--amber:#B97816;--amber-bg:#FFF6E7;--green:#16845B;--green-bg:#EAF7F0;--shadow:0 5px 22px rgba(16,36,56,.055)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--ink);font:14px Inter,Arial,sans-serif}.app{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:246px;background:var(--navy);color:#fff;padding:24px 16px;display:flex;flex-direction:column;z-index:5}.brand{display:flex;align-items:center;gap:11px;padding:2px 10px 27px;border-bottom:1px solid rgba(255,255,255,.12)}.brandmark{width:48px;height:48px;flex:0 0 48px;display:grid;place-items:center;background:transparent}.brandmark img{width:48px;height:48px;object-fit:contain}.task-section{transition:border-color .18s,box-shadow .18s;scroll-margin-top:86px}.task-section.task-active{border-color:var(--gold)!important;box-shadow:0 0 0 2px rgba(182,154,98,.22),var(--shadow)}.nav a.active{border:1px solid rgba(212,189,141,.62);box-shadow:inset 3px 0 0 #D4BD8D;background:rgba(255,255,255,.13)}.task-divider{height:1px;background:linear-gradient(90deg,#D8E0E8,transparent);margin:17px 0}.timeline{display:grid;gap:0}.timeline-item{position:relative;padding:0 0 15px 21px;border-left:1px solid #DCE4EC;margin-left:7px}.timeline-item:before{content:'';position:absolute;left:-4px;top:3px;width:7px;height:7px;border-radius:50%;background:var(--gold);border:1px solid white;box-shadow:0 0 0 1px #D6C49F}.timeline-item:last-child{border-left-color:transparent}.timeline-title{font-size:11px;font-weight:700;color:var(--navy)}.timeline-meta{font-size:10px;color:var(--muted);margin-top:3px}.qr-preview{width:150px;min-height:150px;border:1px dashed #CBD5E1;border-radius:10px;display:grid;place-items:center;background:#fff;padding:8px}.qr-preview img{width:130px;height:130px}.task-grid{display:grid;grid-template-columns:1fr 1fr;gap:15px}.task-card{border:1px solid var(--line);border-radius:10px;padding:14px;background:#fff}.task-card+.task-card{border-left:1px solid var(--line)}.task-card h3{font:600 13px Inter;color:var(--navy);margin:0 0 10px}.task-card p{font-size:11px;color:var(--muted);line-height:1.5;margin:0 0 10px}.brandname{font:700 21px 'Space Grotesk',sans-serif;letter-spacing:-.5px}.brandname span{color:#D4BD8D}.brandtag{font-size:9px;letter-spacing:1.1px;color:#AFC0D0;margin-top:3px}.navlabel{font-size:10px;font-weight:700;letter-spacing:1.3px;color:#8297AA;padding:26px 12px 9px}.nav a{display:flex;align-items:center;gap:12px;padding:11px 13px;border-radius:9px;color:#C5D1DC;text-decoration:none;margin:3px 0;font-weight:500}.nav a.active,.nav a:hover{background:rgba(255,255,255,.11);color:#fff}.nav .ico{width:19px;text-align:center;font-size:16px}.sidebar-bottom{margin-top:auto;padding:15px 12px 4px;border-top:1px solid rgba(255,255,255,.12);color:#AFC0D0;font-size:11px;line-height:1.7}.sidebar-bottom b{color:#E4D4B4}.main{margin-left:246px;min-width:0}.topbar{height:70px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 32px;position:sticky;top:0;z-index:4}.crumb{font-size:12px;color:var(--muted)}.crumb b{color:var(--ink);font-weight:600}.topright{display:flex;align-items:center;gap:13px}.live{display:flex;align-items:center;gap:7px;font-size:11px;color:var(--green);font-weight:700;background:var(--green-bg);padding:7px 10px;border-radius:20px}.dot{width:7px;height:7px;border-radius:50%;background:#22A06B;box-shadow:0 0 0 3px rgba(34,160,107,.13)}.demo{font-size:11px;color:#806B43;background:#F8F3E9;border:1px solid #EDE2CC;border-radius:20px;padding:7px 11px}.avatar{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;background:#E8EFF5;color:var(--navy);font-weight:700;font-size:12px}.content{max-width:1500px;margin:auto;padding:28px 32px 42px}.pagehead{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;flex-wrap:wrap;margin-bottom:23px}.eyebrow{font-size:10px;letter-spacing:1.35px;color:var(--blue);font-weight:800;margin-bottom:7px}.pagehead h1{font:700 27px 'Space Grotesk',sans-serif;letter-spacing:-.7px;color:var(--navy);margin:0 0 6px}.subtitle{color:var(--muted);font-size:13px}.actions{display:flex;gap:9px;flex-wrap:wrap}button{font:600 12px Inter,Arial;cursor:pointer;border:0;border-radius:8px;padding:10px 14px;transition:.15s}button:hover{transform:translateY(-1px)}.btn-primary{background:var(--navy);color:#fff}.btn-primary:hover{background:#1C3C59}.btn-light{background:#fff;color:var(--navy);border:1px solid var(--line)}.btn-blue{background:var(--blue);color:#fff}.btn-small{padding:7px 10px;font-size:11px}.quick-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin:-3px 0 18px}.quick-actions button{min-width:0;min-height:42px;white-space:normal;line-height:1.3;text-align:left;display:flex;align-items:center;justify-content:flex-start;gap:7px}.quick-actions button:focus-visible{outline:3px solid rgba(22,135,201,.28);outline-offset:2px}.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:19px}.kpi{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:17px 18px;box-shadow:var(--shadow);position:relative;overflow:hidden}.kpi-top{display:flex;align-items:center;justify-content:space-between;color:var(--muted);font-size:11px;font-weight:600}.kpi-icon{width:31px;height:31px;border-radius:9px;display:grid;place-items:center;background:var(--blue-soft);color:var(--blue);font-size:15px}.kpi-num{font:700 29px 'Space Grotesk',sans-serif;color:var(--navy);margin:10px 0 3px}.kpi-foot{font-size:10px;color:var(--muted)}.kpi.alert-kpi .kpi-icon{background:var(--red-bg);color:var(--red)}.kpi.alert-kpi .kpi-num{color:var(--red)}.kpi.match-kpi .kpi-icon{background:var(--green-bg);color:var(--green)}.kpi.risk-kpi .kpi-icon{background:var(--amber-bg);color:var(--amber)}.grid-main{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(290px,.9fr);gap:16px;align-items:start}.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);min-width:0}.panel-head{padding:17px 19px 13px;display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid var(--line)}.panel-title{font:700 15px 'Space Grotesk',sans-serif;color:var(--navy)}.panel-sub{font-size:10px;color:var(--muted);margin-top:4px}.panel-body{padding:15px 18px}.count{font-size:10px;color:var(--muted);background:var(--surface2);border:1px solid var(--line);padding:5px 8px;border-radius:20px}.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:13px}.filters input,.filters select,.formgrid input,.formgrid select{font:12px Inter;background:#fff;color:var(--ink);border:1px solid #DCE4ED;border-radius:8px;padding:9px 11px;outline:none}.filters input:focus,.filters select:focus,.formgrid input:focus,.formgrid select:focus{border-color:#6CB5DE;box-shadow:0 0 0 3px rgba(22,135,201,.09)}.filters input{flex:1;min-width:170px}.filters select{min-width:115px}.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:11px;white-space:nowrap}th{text-align:left;color:#8290A0;font-size:9px;letter-spacing:.65px;font-weight:700;padding:11px 10px;background:#FAFBFD;border-bottom:1px solid var(--line)}td{padding:12px 10px;border-bottom:1px solid #EDF1F5;color:#425267}tbody tr:hover{background:#F8FBFE}tbody tr:last-child td{border-bottom:0}.bagid{font-weight:700;color:var(--navy);font-size:11px}.passenger{font-size:10px;color:#94A0AE;margin-top:3px}.riskrow{background:#FFF9F8!important;box-shadow:inset 3px 0 0 #E36A70}.risk{display:inline-flex;align-items:center;gap:5px;border-radius:20px;padding:5px 8px;font-size:9px;font-weight:800;letter-spacing:.3px}.risk:before{content:'';width:6px;height:6px;border-radius:50%;background:currentColor}.risk.HIGH{background:var(--red-bg);color:var(--red)}.risk.MEDIUM{background:var(--amber-bg);color:var(--amber)}.risk.LOW{background:var(--green-bg);color:var(--green)}.status{font-size:10px;font-weight:600;color:#64748B}.progress{display:flex;align-items:center;gap:3px;width:92px}.progress i{height:4px;flex:1;border-radius:5px;background:#E5EAF0}.progress i.done{background:#39A3D5}.progress-label{font-size:9px;color:#8A97A6;margin-top:4px}.empty{padding:25px!important;text-align:center;color:var(--muted)}.alert-item{padding:12px 0;border-bottom:1px solid #EDF1F5}.alert-item:last-child{border-bottom:0}.alerttop{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:7px}.alertbag{font-size:11px;font-weight:700;color:var(--navy)}.alertmsg{font-size:11px;color:#566579;line-height:1.5}.alerttime{font-size:9px;color:#9AA5B2;margin-top:5px}.alert-actions{display:flex;gap:7px;margin-top:9px}.textbtn{background:transparent;color:var(--blue);padding:3px 0;font-size:10px}.textbtn.resolve{color:#738196}.alert-empty{padding:22px 8px;text-align:center;color:var(--muted);font-size:12px}.lower-grid{display:grid;grid-template-columns:1fr 1.35fr;gap:16px;margin-top:16px}.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:9px}.formgrid input,.formgrid select{width:100%;min-width:0}.formgrid button{grid-column:1/-1}.statusmsg{font-size:10px;margin-top:10px;min-height:14px;color:var(--muted)}.good{color:var(--green)}.bad{color:var(--red)}.flight-status{font-size:10px;font-weight:600;color:#64748B}.footer{color:#9AA5B2;font-size:10px;text-align:center;padding:24px 8px 0;line-height:1.8}.role-intro{background:#fff;border:1px solid var(--line);border-left:3px solid var(--gold);border-radius:10px;padding:12px 15px;margin:-7px 0 18px;box-shadow:var(--shadow)}.role-intro strong{display:block;color:var(--navy);font-size:12px;margin-bottom:4px}.role-intro span{color:var(--muted);font-size:11px;line-height:1.5}.mobile-brand{display:none}
.ops-pulse{overflow:hidden}.pulse-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:18px}.pulse-metric{display:flex;align-items:center;gap:9px;padding:12px 13px;background:var(--surface2);border:1px solid var(--line);border-radius:9px;min-width:0}.pulse-metric b{margin-left:auto;font:700 20px 'Space Grotesk',sans-serif;color:var(--navy)}.pulse-label{font-size:11px;color:var(--muted);font-weight:600}.pulse-dot{width:8px;height:8px;border-radius:50%;flex:0 0 8px}.pulse-dot.high{background:var(--red)}.pulse-dot.medium{background:var(--amber)}.pulse-dot.low{background:var(--green)}.pulse-dot.unassigned{background:#8B9AAF}.pulse-heading{display:flex;align-items:baseline;gap:10px;font-size:12px;font-weight:700;color:var(--navy);margin:4px 0 10px}.pulse-heading .panel-sub{font-weight:400}.priority-action{white-space:nowrap}.buffer-value{font-size:11px;font-weight:700;color:var(--navy)}.buffer-value.negative{color:var(--red)}.priority-reason{font-size:10px;color:var(--muted);white-space:normal;max-width:290px;line-height:1.4}@media(max-width:850px){.pulse-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:540px){.pulse-metrics{gap:7px}.pulse-metric{padding:10px 8px;gap:6px}.pulse-label{font-size:10px}.pulse-metric b{font-size:17px}.pulse-heading{display:block}.pulse-heading .panel-sub{display:block;margin-top:3px}}
@media(max-width:1100px){.sidebar{width:210px}.main{margin-left:210px}.content{padding:24px 20px}.topbar{padding:0 20px}.grid-main{grid-template-columns:minmax(0,1.5fr) minmax(260px,.9fr)}}
@media(max-width:850px){.quick-actions{grid-template-columns:repeat(2,minmax(0,1fr))}.sidebar{width:64px;padding:18px 8px}.brand{padding:0 6px 22px}.brandtext,.navlabel,.nav a .navtext,.sidebar-bottom{display:none}.brandmark{width:38px;height:38px}.nav a{justify-content:center;padding:12px 8px}.nav .ico{font-size:18px}.main{margin-left:64px}.grid-main{grid-template-columns:1fr}.lower-grid{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:540px){.quick-actions{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.quick-actions button{font-size:11px;padding:10px 9px}.topbar{height:58px;padding:0 13px}.crumb{font-size:10px}.demo{display:none}.content{padding:20px 12px 30px}.pagehead h1{font-size:23px}.subtitle{font-size:11px}.kpis{gap:8px}.kpi{padding:13px}.kpi-num{font-size:24px}.kpi-top{font-size:9px}.kpi-foot{font-size:9px}.panel-head{padding:14px}.panel-body{padding:12px}.formgrid{grid-template-columns:1fr}.formgrid button{grid-column:auto}.filters input{min-width:100%;flex-basis:100%}.filters select{flex:1}.actions{width:100%}.actions button{flex:1}.pagehead{margin-bottom:16px}}

/* v3.11.0: clear, labelled mobile navigation */
.menu-toggle{display:none;background:#fff;color:var(--navy);border:1px solid var(--line);padding:8px 11px;border-radius:8px;font-size:18px;line-height:1}
.nav-backdrop{display:none}
.nav a{min-height:40px}
.nav a:focus-visible,.menu-toggle:focus-visible{outline:3px solid rgba(22,135,201,.45);outline-offset:2px}
@media(max-width:850px){
 .sidebar{width:276px;max-width:84vw;padding:20px 15px;transform:translateX(-105%);transition:transform .22s ease;box-shadow:12px 0 34px rgba(16,36,56,.18);overflow-y:auto}
 .sidebar.mobile-open{transform:translateX(0)}
 .brand{padding:0 8px 18px}.brandtext,.navlabel,.nav a .navtext,.sidebar-bottom{display:block}
 .brandmark{width:42px;height:42px}.navlabel{padding:19px 12px 7px}
 .nav a{justify-content:flex-start;padding:10px 12px}.nav .ico{font-size:17px;flex:0 0 20px}
 .main{margin-left:0}.menu-toggle{display:inline-flex;align-items:center;justify-content:center}
 .topbar{gap:10px;padding:0 13px}.crumb{flex:1;min-width:0}
 .nav-backdrop.visible{display:block;position:fixed;inset:0;background:rgba(11,25,39,.42);z-index:4}
 body.nav-locked{overflow:hidden}
}

/* v3.13: consistent compact navigation */
.nav{overflow-y:auto;min-height:0;padding:4px 0 10px;scrollbar-width:thin}.navlabel{padding-top:17px}.nav a{min-height:38px;font-size:12px}.sidebar{overflow:hidden}

/* v3.13 Compact Operations: use screen space without hiding essential controls */
.topbar{height:56px;padding:0 22px}.content{padding:16px 22px 24px;max-width:1600px}
.pagehead{margin-bottom:12px;gap:10px}.pagehead h1{font-size:23px;margin-bottom:3px}.eyebrow{margin-bottom:4px}.subtitle{font-size:11px}
.role-intro{padding:9px 12px;margin-bottom:11px}.quick-actions{gap:7px;margin:0 0 11px}.quick-actions button{min-height:35px;padding:8px 11px;font-size:11px}
.kpis{gap:9px;margin-bottom:11px}.kpi{padding:10px 13px;border-radius:9px}.kpi-icon{width:26px;height:26px}.kpi-num{font-size:23px;margin:5px 0 1px}.kpi-foot{font-size:9px}
.ops-pulse{margin-bottom:11px!important}.panel{border-radius:9px}.panel-head{padding:11px 14px 9px}.panel-title{font-size:13px}.panel-sub{font-size:9px}.panel-body{padding:10px 13px}
.grid-main{gap:11px}.lower-grid{gap:11px}.task-grid{gap:10px}.task-card{padding:10px}.task-card h3{margin-bottom:7px}.task-card p{margin-bottom:7px}.task-divider{margin:10px 0}
th,td{padding:8px 8px}.filters{gap:6px;margin-bottom:8px}.filters input,.filters select,.formgrid input,.formgrid select{padding:7px 9px;font-size:11px}
.history-list{display:grid;gap:6px}.history-entry{border:1px solid var(--line);border-radius:8px;background:#fff;overflow:hidden}.history-entry summary{display:grid;grid-template-columns:90px minmax(90px,.8fr) minmax(150px,1.8fr) auto;align-items:center;gap:9px;padding:9px 11px;cursor:pointer;list-style:none;min-height:38px}.history-entry summary::-webkit-details-marker{display:none}.history-entry summary:after{content:'＋';color:var(--blue);font-weight:700;font-size:14px}.history-entry[open] summary:after{content:'−'}.history-kind{font-size:9px;color:var(--muted);font-weight:700;text-transform:uppercase}.history-bag{font-size:11px;font-weight:700;color:var(--navy)}.history-event{font-size:11px;font-weight:600;color:var(--ink);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.history-time{font-size:9px;color:var(--muted);white-space:nowrap}.history-details{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;padding:9px 11px 11px;border-top:1px solid var(--line);background:var(--surface2);font-size:10px;color:var(--muted)}.history-details b{display:block;color:var(--ink);font-size:9px;margin-bottom:3px}.history-details span{overflow-wrap:anywhere}
@media(min-width:851px){.content{padding-top:13px}.role-intro{font-size:11px}.pulse-metric{padding:8px 10px}.pulse-metrics{gap:7px;margin-bottom:10px}.panel-body{padding-top:9px;padding-bottom:9px}}
@media(max-width:850px){.sidebar{width:276px;max-width:84vw;padding:20px 15px;transform:translateX(-105%);transition:transform .22s ease;box-shadow:12px 0 34px rgba(16,36,56,.18);overflow-y:auto}.sidebar.mobile-open{transform:translateX(0)}.brand{padding:0 8px 18px}.brandtext,.navlabel,.nav a .navtext,.sidebar-bottom{display:block}.brandmark{width:42px;height:42px}.navlabel{padding:17px 12px 7px}.nav a{justify-content:flex-start;padding:10px 12px}.nav .ico{font-size:17px;flex:0 0 20px}.main{margin-left:0}.menu-toggle{display:inline-flex;align-items:center;justify-content:center}.topbar{gap:9px;padding:0 13px}.crumb{flex:1;min-width:0}.nav-backdrop.visible{display:block;position:fixed;inset:0;background:rgba(11,25,39,.42);z-index:4}body.nav-locked{overflow:hidden}.content{padding:12px 14px 20px}.grid-main{grid-template-columns:minmax(0,1fr)}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:540px){.topbar{height:54px}.content{padding:10px 10px 18px}.pagehead h1{font-size:21px}.quick-actions{grid-template-columns:repeat(2,minmax(0,1fr))}.quick-actions button{font-size:10px;padding:8px}.kpis{gap:7px}.kpi{padding:9px}.history-entry summary{grid-template-columns:65px minmax(70px,.7fr) minmax(100px,1.5fr) auto;gap:5px;padding:8px}.history-kind{font-size:8px}.history-event{font-size:10px}.history-time{display:none}.history-details{grid-template-columns:1fr 1fr}.topright{gap:6px}}

/* v3.14 dashboard layout: pair registration with flight schedule; collapse history */
.lower-grid{grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px;align-items:start}
#history,#bagOps{grid-column:1/-1;margin-top:0!important}
.history-collapse{width:100%}
.history-collapse-head{list-style:none;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:13px 16px;cursor:pointer;background:#fff;border-radius:12px;min-height:54px}
.history-collapse-head::-webkit-details-marker{display:none}
.history-collapse-head:after{content:'＋';font-size:18px;color:var(--blue);font-weight:700;margin-left:8px}
.history-collapse[open] .history-collapse-head:after{content:'−'}
.history-collapse-head strong{display:block;font-size:13px;color:var(--navy)}
.history-collapse-head small{display:block;font-size:10px;color:var(--muted);margin-top:3px}
#history .panel-body{border-top:1px solid var(--line)}
@media(max-width:850px){.lower-grid{grid-template-columns:1fr}#history,#bagOps{grid-column:1}}
</style></head>
<body><div id="loginGate" style="position:fixed;inset:0;background:#102438;z-index:99;display:flex;align-items:center;justify-content:center;padding:20px"><form id="loginForm" style="background:white;padding:28px;border-radius:14px;width:min(380px,100%);box-shadow:0 20px 70px #0004"><div style="display:flex;align-items:center;gap:10px;margin-bottom:12px"><img src="data:image/png;base64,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" style="width:64px;height:64px;object-fit:contain"><div style="font:700 23px 'Space Grotesk';color:#102438">WingsTrack</div></div><div style="color:#718096;font-size:12px;margin-bottom:20px">Secure operations sign in</div><input id="loginUser" required placeholder="Username" style="width:100%;padding:12px;margin-bottom:10px;border:1px solid #dce4ed;border-radius:8px"><input id="loginPass" required type="password" placeholder="Password" style="width:100%;padding:12px;margin-bottom:14px;border:1px solid #dce4ed;border-radius:8px"><button class="btn-primary" style="width:100%">Sign in</button><div style="display:flex;justify-content:space-between;gap:8px;margin-top:14px"><button type="button" class="textbtn" onclick="showRecovery('username')">Forgot username?</button><button type="button" class="textbtn" onclick="showRecovery('password')">Forgot password?</button></div><div id="loginError" style="color:#D94B55;font-size:11px;margin-top:12px"></div><div id="recoveryBox" style="display:none;margin-top:14px;border-top:1px solid #e5ebf1;padding-top:14px"><b id="recoveryTitle" style="font-size:13px;color:#102438">Account recovery</b><input id="recoveryEmail" type="email" placeholder="Verified email address" style="width:100%;padding:12px;margin-top:10px;border:1px solid #dce4ed;border-radius:8px"><button id="recoverySubmit" type="button" class="btn-primary" style="width:100%;margin-top:10px" onclick="submitRecovery()">Send recovery email</button><button type="button" class="textbtn" onclick="hideRecovery()" style="margin-top:8px">Back to sign in</button><div id="recoveryMessage" style="font-size:11px;margin-top:8px"></div></div><div id="resetBox" style="display:none;margin-top:14px;border-top:1px solid #e5ebf1;padding-top:14px"><b style="font-size:13px;color:#102438">Create a new password</b><input id="newPassword" type="password" minlength="12" placeholder="New password (12+ characters)" style="width:100%;padding:12px;margin-top:10px;border:1px solid #dce4ed;border-radius:8px"><input id="confirmPassword" type="password" minlength="12" placeholder="Confirm new password" style="width:100%;padding:12px;margin-top:10px;border:1px solid #dce4ed;border-radius:8px"><button type="button" class="btn-primary" style="width:100%;margin-top:10px" onclick="submitPasswordReset()">Reset password</button><div id="resetMessage" style="font-size:11px;margin-top:8px"></div></div></form></div><div class="app" id="appRoot" style="display:none">
<aside class="sidebar"><div class="brand"><div class="brandmark"><img alt="WingsTrack winged baggage logo" src="data:image/png;base64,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"></div><div class="brandtext"><div class="brandname">Wings<span>Track</span></div><div class="brandtag">BAGGAGE INTELLIGENCE</div></div></div>
<nav class="nav"><div class="navlabel">WORKSPACE</div><a id="navOverview" class="active" href="#overview"><span class="ico">▦</span><span class="navtext">Home / Overview</span></a><a id="navTracking" href="#tracking"><span class="ico">⌕</span><span class="navtext">Find a bag</span></a><a id="navRegister" href="#register"><span class="ico">＋</span><span class="navtext">Register a bag</span></a><a id="navFlights" href="#flights"><span class="ico">✈</span><span class="navtext">Flight information</span></a><a id="navBagOps" href="#bagOps"><span class="ico">⇄</span><span class="navtext">Bag handling</span></a><a id="navHistory" href="#history"><span class="ico">◷</span><span class="navtext">History</span></a><div class="navlabel">MONITORING</div><a id="navAlerts" href="#alerts"><span class="ico">⚑</span><span class="navtext">Risk alerts</span></a><div class="navlabel">SUPERVISION & ADMIN</div><a id="navAssignments" style="display:none" href="#taskAssignments"><span class="ico">⇄</span><span class="navtext">Team assignments</span></a><a id="navMctRules" style="display:none" href="#mctRulesPanel"><span class="ico">◷</span><span class="navtext">Connection time rules</span></a><a id="navUsers" style="display:none" href="#userAdminPanel"><span class="ico">♙</span><span class="navtext">User accounts</span></a></nav>
<div class="sidebar-bottom"><b>WingsTrack</b><br>Intelligent Baggage Connection & Tracking System<br><br>Prototype · Demo environment</div></aside><div id="navBackdrop" class="nav-backdrop" onclick="closeMobileNav()" aria-hidden="true"></div>
<div class="main"><div class="topbar"><button class="menu-toggle" type="button" onclick="toggleMobileNav()" aria-label="Open navigation menu" aria-expanded="false" id="menuToggle">☰</button><div class="crumb">WingsTrack <span style="color:#B7C1CC"> / </span> <b>Operations overview</b></div><div class="topright"><div class="live"><span class="dot"></span> SYSTEM ONLINE</div><div class="demo">DEMO DATA</div><div id="userIdentity" style="display:flex;align-items:center;gap:8px"><div class="avatar" id="userAvatar">WT</div><div style="font-size:10px;line-height:1.35;color:#718096"><b id="userRoleLabel" style="display:block;color:#253449">Signed in</b><span id="userNameLabel">Account</span></div><button id="signOutBtn" class="btn-light btn-small" type="button" onclick="signOut()" title="Sign out / Switch user">Sign out</button></div></div></div>
<main class="content task-section" id="overview">
<div class="pagehead"><div><div class="eyebrow">BAGGAGE CONTROL CENTRE</div><h1 id="roleTitle">Transfer Operations</h1><div class="subtitle" id="roleSubtitle">A clear view of baggage movement, flight connections and handling priorities.</div></div><div class="actions"><button id="riskRecalcBtn" class="btn-light" onclick="recalculate()">↻ Recalculate risk</button><button class="btn-primary" onclick="refreshAll()">Refresh dashboard&nbsp; ↻</button></div></div>
<div class="role-intro" id="roleIntro"><strong>Operations workspace</strong><span>Role-based operational workspace.</span></div><section class="panel" id="recoveryEmailPanel" style="margin-bottom:18px"><div class="panel-head"><div><div class="panel-title">Account recovery email</div><div class="panel-sub">Set or update your email. Password recovery is enabled after you verify it from your inbox.</div></div><span class="count" id="recoveryEmailStatus">NOT VERIFIED</span></div><div class="panel-body"><form id="myEmailForm" class="formgrid"><input id="myRecoveryEmail" name="email" type="email" placeholder="Your recovery email address" required><input id="myEmailCurrentPassword" name="current_password" type="password" placeholder="Confirm current password" required><button class="btn-light" type="submit">Send verification link</button></form><div class="statusmsg" id="myEmailStatus"></div></div></section><div class="kpis"><div class="kpi"><div class="kpi-top">TOTAL BAGS <span class="kpi-icon">▣</span></div><div class="kpi-num" id="total">—</div><div class="kpi-foot">Bags currently in the system</div></div><div class="kpi match-kpi"><div class="kpi-top">ON TRACK <span class="kpi-icon">✓</span></div><div class="kpi-num" id="matched">—</div><div class="kpi-foot">Bags assessed as low connection risk</div></div><div class="kpi risk-kpi"><div class="kpi-top">AT RISK <span class="kpi-icon">!</span></div><div class="kpi-num" id="high">—</div><div class="kpi-foot">High or medium connection risk</div></div><div class="kpi alert-kpi"><div class="kpi-top">FLIGHTS TODAY <span class="kpi-icon">✈</span></div><div class="kpi-num" id="flightsToday">—</div><div class="kpi-foot">Flights with departure scheduled today (UTC)</div></div></div>
<div class="quick-actions" aria-label="Main work actions"><button class="btn-primary" onclick="jumpTo('bagOps')" title="Scan a baggage tag">▦ Scan a bag</button><button class="btn-light" onclick="jumpTo('tracking')" title="Search by bag tag, passenger or flight">⌕ Find a bag</button><button class="btn-light" onclick="jumpTo('flights')">✈ Flight information</button><button class="btn-light" onclick="jumpTo('alerts')">⚑ Risk alerts</button><button class="btn-light" onclick="jumpTo('register')">＋ Register a bag</button><button class="btn-light" onclick="jumpTo('bagOps')">◷ Bag journey</button><button class="btn-light" onclick="jumpTo('bagOps')">⇄ Assign / transfer / load</button><button class="btn-light" onclick="jumpTo('history')">⌁ History</button></div>
<section class="panel ops-pulse task-section" id="opsPulse" style="margin-bottom:18px"><div class="panel-head"><div><div class="panel-title">Operational priority overview</div><div class="panel-sub">A live-style view of the current baggage workload and the connections needing attention first.</div></div><span class="count" id="pulseScope">CURRENT VIEW</span></div><div class="panel-body"><div class="pulse-metrics"><div class="pulse-metric"><span class="pulse-dot high"></span><span class="pulse-label">High risk</span><b id="pulseHigh">—</b></div><div class="pulse-metric"><span class="pulse-dot medium"></span><span class="pulse-label">Medium risk</span><b id="pulseMedium">—</b></div><div class="pulse-metric"><span class="pulse-dot low"></span><span class="pulse-label">Low risk</span><b id="pulseLow">—</b></div><div class="pulse-metric"><span class="pulse-dot unassigned"></span><span class="pulse-label">Unassigned</span><b id="pulseUnassigned">—</b></div></div><div class="pulse-heading">Priority queue <span class="panel-sub">Highest risk and smallest connection buffer first</span></div><div class="tablewrap"><table><thead><tr><th>BAG</th><th>FLIGHT / AIRPORT</th><th>RISK</th><th>CONNECTION BUFFER</th><th>RECOMMENDED ACTION</th><th></th></tr></thead><tbody id="priorityQueue"><tr><td colspan="6" class="empty">Loading operational priorities…</td></tr></tbody></table></div><div class="statusmsg" id="pulseStatus">Priority order is based on the current risk assessment and recorded connection slack.</div></div></section>
<div class="grid-main"><section class="panel task-section" id="tracking"><div class="panel-head"><div><div class="panel-title">Transfer bag tracking</div><div class="panel-sub">Monitor each bag's connection journey and current handling status.</div></div><span class="count" id="bagCount">— records</span></div><div class="panel-body"><div class="filters"><input id="search" placeholder="Search bag tag, passenger or flight…" oninput="loadBags()"><select id="riskFilter" onchange="loadBags()"><option value="">All risk levels</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select><select id="statusFilter" onchange="loadBags()"><option value="">All statuses</option><option>In Transit</option><option>Matched</option><option>Awaiting Scan</option></select><select id="airportFilter" onchange="loadBags()"><option value="">All airports</option></select><select id="flightFilter" onchange="loadBags()"><option value="">All onward flights</option></select></div><div class="tablewrap"><table><thead><tr><th>BAG IDENTIFICATION</th><th>ONWARD FLIGHT</th><th>JOURNEY</th><th>LAST LOCATION</th><th>STATUS</th><th>RISK / DECISION</th><th>ASSIGNED OPERATOR</th><th>ACTION</th></tr></thead><tbody id="bags"><tr><td colspan="8" class="empty">Loading baggage records…</td></tr></tbody></table></div><div class="statusmsg" id="bagStatus"></div></div></section>
<section class="panel task-section" id="alerts"><div class="panel-head"><div><div class="panel-title">Connection risk alerts</div><div class="panel-sub">Prioritised handling notifications</div></div><span class="count" id="alertCount">Active</span></div><div class="panel-body" id="alertList"><div class="alert-empty">Loading alerts…</div></div></section></div>
<div class="lower-grid"><section class="panel task-section" id="register"><div class="panel-head"><div><div class="panel-title">Register a transfer bag</div><div class="panel-sub">Add a baggage record and its inbound arrival time to calculate MCT-based connection risk. Times are entered in UTC.</div></div><span class="count">NEW RECORD</span></div><div class="panel-body"><div class="panel-sub" style="margin-bottom:12px">For MCT-based assessment, enter the inbound arrival time in UTC and the applicable minimum connection time (MCT) in minutes. Default MCT: 60 minutes.</div><form class="formgrid" id="bagForm"><input name="tag" placeholder="Bag tag number *" required><input name="passenger" placeholder="Passenger reference"><input name="origin" placeholder="Origin airport / city"><input name="onward_flight" placeholder="Onward flight number"><input name="inbound_arrival_at" type="datetime-local" aria-label="Inbound arrival time UTC" title="Inbound arrival time (UTC)"><input name="transfer_airport" placeholder="Transfer airport code (e.g. ADD)" maxlength="8"><input name="airline" placeholder="Airline (e.g. Ethiopian Airlines)"><select name="connection_type"><option>International-to-International</option><option>International-to-Domestic</option><option>Domestic-to-International</option><option>Domestic-to-Domestic</option></select><input name="mct_minutes" type="number" min="15" max="240" value="60" placeholder="Fallback MCT minutes" title="Used only when no matching MCT rule exists"><input name="connection_deadline" placeholder="Connection deadline (optional)"><input name="last_location" placeholder="Current location" value="Transfer Area"><button class="btn-primary" type="submit">＋&nbsp; Register bag</button></form><div class="statusmsg" id="formStatus"></div></div></section><section class="panel task-section" id="flights"><div class="panel-head"><div><div class="panel-title">Onward flight schedule</div><div class="panel-sub">Flights associated with transfer baggage records.</div></div><span class="count">FLIGHT OPERATIONS</span></div><div class="panel-body"><div class="tablewrap"><table><thead><tr><th>FLIGHT</th><th>DESTINATION</th><th>DEPARTURE (UTC)</th><th>FLIGHT STATUS</th></tr></thead><tbody id="flightsBody"><tr><td colspan="4" class="empty">Loading flights…</td></tr></tbody></table></div></div></section><section class="panel task-section" id="history"><details class="history-collapse"><summary class="history-collapse-head"><span><strong>History</strong><small>One place for baggage handling, scans and authorised system activity.</small></span><span class="count" id="historyCount">RECENT ACTIVITY</span></summary><div class="panel-body"><div class="filters"><input id="historySearch" type="search" placeholder="Search bag tag, event or user" oninput="renderHistory()"><select id="historyType" onchange="renderHistory()"><option value="All">All activity</option><option value="Baggage">Baggage activity</option><option value="System">System activity</option></select><button class="btn-light btn-small" onclick="loadHistory()">Refresh</button></div><div id="historyBody" class="history-list"><div class="empty">Loading history…</div></div><div class="panel-sub" style="margin-top:10px">Bag-specific timeline remains available inside Bag handling after entering a bag tag.</div></div></details></section><section class="panel task-section" id="bagOps"><div class="panel-head"><div><div class="panel-title">Bag operations workflow</div><div class="panel-sub">Assign flights, confirm transfer and verify aircraft loading without leaving the dashboard.</div></div><span class="count">BAG HANDLING</span></div><div class="panel-body"><div class="task-grid"><div class="task-card"><h3>1 · Select baggage</h3><div class="formgrid"><input id="opsBagTag" placeholder="Enter or scan bag tag"><input id="opsFlightNo" placeholder="Onward flight number"><button class="btn-primary" onclick="assignFlight()">Assign flight</button></div><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px"><button class="btn-light btn-small" onclick="showBagQR()">Generate bag QR</button><button class="btn-light btn-small" onclick="startCameraScan()">Scan with camera</button><button class="btn-light btn-small" onclick="recordManualScan()">Record scan</button></div><div class="formgrid" style="margin-top:10px"><input id="scanLocation" value="Transfer Area" placeholder="Scan location"><select id="scanEvent"><option>Bag scanned</option><option>Arrived at transfer airport</option><option>At sorting area</option><option>Transfer belt scan</option><option>At aircraft loading</option><option>Manual verification</option></select></div><div id="scanQueueStatus" class="statusmsg">Offline scan queue: 0 pending</div><div id="qrBox" class="qr-preview" style="margin-top:12px">QR preview</div><div id="opsStatus" class="statusmsg"></div><video id="scanVideo" playsinline style="display:none;width:100%;max-width:260px;margin-top:10px;border-radius:8px"></video></div><div class="task-card"><h3>2 · Confirm handling milestones</h3><p>Each action is timestamped and added to the bag history.</p><div class="formgrid"><input id="transferLocation" value="Transfer Area" placeholder="Transfer location"><button class="btn-primary" onclick="confirmTransfer()">Confirm transfer</button><input id="loadingLocation" value="Aircraft Loading" placeholder="Loading location"><button class="btn-primary" onclick="verifyLoading()">Verify loading</button></div></div></div><div class="task-divider"></div><div class="task-card task-section" id="historyPanel"><h3>Bag-specific timeline</h3><div class="filters"><button class="btn-light btn-small" onclick="loadBagHistory()">Refresh history</button><span id="bagTimelineSummary" class="count">NO BAG SELECTED</span></div><div id="bagTimeline" class="timeline"><div class="alert-empty">Enter a bag tag to view its history.</div></div></div></div></section></div>
<section class="panel task-section" id="taskAssignments" style="display:none;margin-top:16px"><div class="panel-head"><div><div class="panel-title">Operator task assignment</div><div class="panel-sub">Assign a baggage record to an active Operator account. Operators will see only their assigned bags.</div></div><span class="count">SUPERVISOR / ADMIN</span></div><div class="panel-body"><form id="assignmentForm" class="formgrid"><input id="assignmentBagTag" placeholder="Bag tag number *" required><select id="assignmentOperator" required><option value="">Select active operator</option></select><button class="btn-primary" type="submit">Assign bag to operator</button></form><div class="statusmsg" id="assignmentStatus"></div></div></section>
<section class="panel task-section" id="userAdminPanel" style="display:none;margin-top:16px"><div class="panel-head"><div><div class="panel-title">User management</div><div class="panel-sub">Admin controls for operational accounts and access roles.</div></div><span class="count">ADMIN ONLY</span></div><div class="panel-body"><form id="userForm" class="formgrid"><input name="username" placeholder="Username (min. 3 characters)" required minlength="3"><input name="password" type="password" placeholder="Temporary password (12+ characters)" required minlength="12"><input name="email" type="email" placeholder="User recovery email *" required><select name="role"><option>Operator</option><option>Supervisor</option><option>Admin</option></select><button class="btn-primary" type="submit">＋ Create user</button></form><div class="statusmsg" id="userStatus"></div><div class="tablewrap"><table><thead><tr><th>USERNAME</th><th>EMAIL / VERIFICATION</th><th>ROLE</th><th>STATUS</th><th>CREATED</th><th>ACTION</th></tr></thead><tbody id="usersBody"><tr><td colspan="6" class="empty">Loading users…</td></tr></tbody></table></div></div></section>

<section class="panel task-section" id="mctRulesPanel" style="display:none;margin-top:16px"><div class="panel-head"><div><div class="panel-title">Minimum Connection Time rules</div><div class="panel-sub">Configure MCT by transfer airport, airline and connection type. Use * as airline for a general airport rule.</div></div><span class="count">ADMIN / SUPERVISOR</span></div><div class="panel-body"><form id="mctRuleForm" class="formgrid"><input name="airport_code" placeholder="Airport code (e.g. ADD) *" required maxlength="8"><input name="airline" placeholder="Airline or * for all airlines" value="*"><select name="connection_type"><option>International-to-International</option><option>International-to-Domestic</option><option>Domestic-to-International</option><option>Domestic-to-Domestic</option></select><input name="mct_minutes" type="number" min="15" max="240" placeholder="MCT minutes *" required><button class="btn-primary" type="submit">＋ Save MCT rule</button></form><div class="statusmsg" id="mctRuleStatus"></div><div class="tablewrap"><table><thead><tr><th>AIRPORT</th><th>AIRLINE</th><th>CONNECTION TYPE</th><th>MCT</th><th>STATUS</th><th>ACTION</th></tr></thead><tbody id="mctRulesBody"><tr><td colspan="6" class="empty">Loading MCT rules…</td></tr></tbody></table></div><div class="panel-sub" style="margin-top:10px">A specific airline rule takes priority over the airport-wide * rule. Existing bags pick up updated active rules when risk is recalculated. If no rule matches, the fallback MCT entered during registration is used.</div></div></section>
<div class="footer">WingsTrack · Intelligent Baggage Connection & Tracking System<br>Part of the Wings brand family · Prototype with sample data only · Not connected to live airline or airport systems.</div>
</main></div></div>
<script>
const $=id=>document.getElementById(id);const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let authToken=sessionStorage.getItem('wingstrack_token')||'';let currentUser=null;
async function api(path,opts={}){const headers={"Content-Type":"application/json",...(opts.headers||{})};if(authToken)headers.Authorization='Bearer '+authToken;const r=await fetch(path,{...opts,headers});if(!r.ok){let e="Request failed";try{e=(await r.json()).detail||e}catch{}throw new Error(e)}return r.json()}
$('loginForm').addEventListener('submit',async e=>{e.preventDefault();$('loginError').textContent='Signing in…';try{const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:$('loginUser').value,password:$('loginPass').value})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'Sign in failed');authToken=d.access_token;sessionStorage.setItem('wingstrack_token',authToken);currentUser=d.user;$('loginGate').style.display='none';$('appRoot').style.display='block';applyRoleUI();refreshAll()}catch(err){$('loginError').textContent=err.message}});
let recoveryMode='password';const resetToken=new URLSearchParams(location.search).get('reset_token');
function showRecovery(mode){recoveryMode=mode;$('recoveryBox').style.display='block';$('resetBox').style.display='none';$('recoveryTitle').textContent=mode==='username'?'Recover username':'Reset password';$('recoverySubmit').textContent=mode==='username'?'Send username':'Send password reset link';$('recoveryMessage').textContent='';$('recoveryEmail').value=''}
function hideRecovery(){$('recoveryBox').style.display='none';$('loginError').textContent=''}
async function submitRecovery(){const email=$('recoveryEmail').value.trim();if(!email){$('recoveryMessage').textContent='Enter your verified email address.';return}const endpoint=recoveryMode==='username'?'/api/auth/forgot-username':'/api/auth/forgot-password';$('recoveryMessage').textContent='Sending…';try{const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email})});const d=await r.json();if(!r.ok)throw Error(d.detail||'Request failed');$('recoveryMessage').textContent=d.message;$('recoveryMessage').style.color='#16845B'}catch(e){$('recoveryMessage').textContent=e.message;$('recoveryMessage').style.color='#D94B55'}}
async function submitPasswordReset(){const p=$('newPassword').value,c=$('confirmPassword').value;if(p.length<12){$('resetMessage').textContent='Use at least 12 characters.';return}if(p!==c){$('resetMessage').textContent='Passwords do not match.';return}try{const r=await fetch('/api/auth/reset-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:resetToken,new_password:p})});const d=await r.json();if(!r.ok)throw Error(d.detail||'Reset failed');$('resetMessage').textContent=d.message;$('resetMessage').style.color='#16845B';history.replaceState({},'',location.pathname)}catch(e){$('resetMessage').textContent=e.message;$('resetMessage').style.color='#D94B55'}}
if(resetToken){$('loginForm').querySelectorAll(':scope > input,:scope > button').forEach(el=>el.style.display='none');$('resetBox').style.display='block';$('loginError').textContent='Use the one-time link to set a new password.'}

if(authToken&&!resetToken){fetch('/api/auth/me',{headers:{Authorization:'Bearer '+authToken}}).then(r=>{if(!r.ok)throw Error();return r.json()}).then(u=>{currentUser=u;$('loginGate').style.display='none';$('appRoot').style.display='block';applyRoleUI();refreshAll()}).catch(()=>{sessionStorage.removeItem('wingstrack_token');authToken=''})}
async function signOut(){
 const oldToken=authToken;
 try{if(oldToken){await fetch('/api/auth/logout',{method:'POST',headers:{Authorization:'Bearer '+oldToken,'Content-Type':'application/json'}})}}catch(e){}
 sessionStorage.removeItem('wingstrack_token');authToken='';currentUser=null;
 stopCameraScan();
 $('appRoot').style.display='none';$('loginGate').style.display='flex';
 $('loginForm').reset();$('loginError').textContent='You have signed out. Sign in with another account.';
 $('loginUser').focus();
}
$('myEmailForm').addEventListener('submit',async e=>{e.preventDefault();const email=$('myRecoveryEmail').value.trim(),current_password=$('myEmailCurrentPassword').value;$('myEmailStatus').textContent='Sending verification link…';try{const d=await api('/api/auth/email',{method:'POST',body:JSON.stringify({email,current_password})});$('myEmailStatus').textContent=d.message;$('myEmailStatus').className='statusmsg good';$('myEmailCurrentPassword').value='';$('recoveryEmailStatus').textContent='PENDING VERIFICATION'}catch(err){$('myEmailStatus').textContent=err.message;$('myEmailStatus').className='statusmsg bad'}});
function fmt(s){if(!s)return "—";let d=new Date(s);return isNaN(d)?esc(s):d.toLocaleString([], {month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit'})}
function applyRoleUI(){
 const role=currentUser?.role||'Operator';
 $('myRecoveryEmail').value=currentUser?.email||'';$('recoveryEmailStatus').textContent=currentUser?.email_verified?'VERIFIED':(currentUser?.email?'PENDING VERIFICATION':'NOT SET');
 const configs={
  Admin:{title:'Administration & Operations Centre',subtitle:'Full-system oversight, access administration and baggage operations.',intro:'Administrator workspace',detail:'You have full visibility across operations, user access, system activity and baggage handling.',sections:['overview','tracking','alerts','register','flights','bagOps','history','taskAssignments','userAdminPanel','mctRulesPanel']},
  Supervisor:{title:'Supervisor Control Centre',subtitle:'Coordinate flight connections, monitor risks and oversee baggage handling.',intro:'Supervisor workspace',detail:'Monitor operational performance, review connection risks, prioritise exceptions and coordinate the baggage team.',sections:['overview','tracking','alerts','register','flights','bagOps','history','taskAssignments','mctRulesPanel']},
  Operator:{title:'Baggage Handling Workstation',subtitle:'Your operational workspace for baggage registration, scanning and handling milestones.',intro:'Operator workspace',detail:'Register and identify bags, scan handling events, assign the onward flight and confirm transfer and loading steps. Risk escalation and user administration are reserved for authorised roles.',sections:['overview','tracking','alerts','register','flights','bagOps','history']}
 };
 const c=configs[role]||configs.Operator;
 $('roleTitle').textContent=c.title;$('roleSubtitle').textContent=c.subtitle;
 $('roleIntro').innerHTML='<strong>'+c.intro+'</strong><span>'+c.detail+'</span>';
 $('userAvatar').textContent=role==='Admin'?'AD':role==='Supervisor'?'SV':'OP';
 $('userRoleLabel').textContent=role;$('userNameLabel').textContent=currentUser?.username||'Account';
 const sectionIds=['overview','tracking','alerts','register','flights','bagOps','history','taskAssignments','userAdminPanel','mctRulesPanel'];
 sectionIds.forEach(id=>{const el=$(id);if(el)el.style.display=c.sections.includes(id)?'':'none'});
 const navMap={navOverview:'overview',navTracking:'tracking',navAlerts:'alerts',navRegister:'register',navFlights:'flights',navAssignments:'taskAssignments',navBagOps:'bagOps',navHistory:'history',navUsers:'userAdminPanel',navMctRules:'mctRulesPanel'};
 Object.entries(navMap).forEach(([navId,sectionId])=>{const el=$(navId);if(el)el.style.display=c.sections.includes(sectionId)?'flex':'none'});
 $('riskRecalcBtn').style.display=(role==='Admin'||role==='Supervisor')?'':'none';
 const landing=role==='Operator'?'register':role==='Supervisor'?'tracking':'overview';
 document.querySelectorAll('.nav a').forEach(a=>a.classList.toggle('active',a.getAttribute('href')==='#'+landing));
 setTimeout(()=>{const target=$(landing);if(target)target.scrollIntoView({behavior:'smooth',block:'start'})},80);
 document.querySelectorAll('.navlabel').forEach(label=>{let node=label.nextElementSibling,has=false;while(node&&node.classList.contains('nav')===false&&node.tagName!=='DIV'&&node.tagName!=='NAV'){if(node.tagName==='A'&&node.style.display!=='none')has=true;node=node.nextElementSibling}label.style.display=has?'':'none'});
}
async function loadOverview(){let d=await api('/api/overview');$('total').textContent=d.total_bags}
function jumpTo(id){const el=$(id);if(!el)return;el.scrollIntoView({behavior:'smooth',block:'start'});document.querySelectorAll('.task-section').forEach(x=>x.classList.remove('task-active'));el.classList.add('task-active')}
function toggleSidebar(force){const side=document.querySelector('.sidebar');if(!side)return;const open=typeof force==='boolean'?force:!side.classList.contains('sidebar-open');side.classList.toggle('sidebar-open',open);const btn=$('mobileMenuBtn');if(btn){btn.setAttribute('aria-expanded',String(open));btn.setAttribute('aria-label',open?'Close navigation':'Open navigation');btn.textContent=open?'✕ Close':'☰ Menu'}const shade=$('sidebarBackdrop');if(shade)shade.style.display=open?'block':'none'}
document.querySelectorAll('.sidebar .nav a').forEach(a=>a.addEventListener('click',()=>toggleSidebar(false)));window.addEventListener('resize',()=>{if(window.innerWidth>850)toggleSidebar(false)});
function progressFor(x){let t=((x.last_location||'')+' '+(x.status||'')).toLowerCase();let n=1;if(t.includes('transfer')||t.includes('sorting')||t.includes('sort'))n=2;if(t.includes('sort'))n=3;if(t.includes('load')||t.includes('loaded'))n=4;return `<div class="progress">${[1,2,3,4].map(i=>`<i class="${i<=n?'done':''}"></i>`).join('')}</div><div class="progress-label">${['Arrived','Transfer','Sorting','Loaded'][n-1]}</div>`}
function updateSelectOptions(id,values,placeholder){const el=$(id),selected=el.value;el.innerHTML='<option value="">'+placeholder+'</option>'+values.map(v=>'<option value="'+esc(v)+'">'+esc(v)+'</option>').join('');if(values.includes(selected))el.value=selected}
function renderPriorityQueue(rows){const high=rows.filter(x=>x.risk==='HIGH').length,medium=rows.filter(x=>x.risk==='MEDIUM').length,low=rows.filter(x=>x.risk==='LOW').length,unassigned=rows.filter(x=>!x.assigned_to).length;$('pulseHigh').textContent=high;$('pulseMedium').textContent=medium;$('pulseLow').textContent=low;$('pulseUnassigned').textContent=unassigned;$('pulseScope').textContent=rows.length+' BAGS IN VIEW';const rank={HIGH:0,MEDIUM:1,LOW:2};const queue=[...rows].filter(x=>!['Loaded','Flight Departed','Completed'].includes(x.status)).sort((a,b)=>(rank[a.risk]??3)-(rank[b.risk]??3)||(Number(a.connection_slack_minutes??999999)-Number(b.connection_slack_minutes??999999))).slice(0,5);$('priorityQueue').innerHTML=queue.map(x=>{const slack=x.connection_slack_minutes;const buffer=slack===null||slack===undefined?'Not assessed':Number(slack)+' min';return `<tr><td><b>${esc(x.tag)}</b><div class="passenger">${esc(x.passenger||'Passenger not specified')}</div></td><td><b>${esc(x.onward_flight||'—')}</b><div class="passenger">${esc(x.transfer_airport||'Airport not set')}</div></td><td><span class="risk ${esc(x.risk)}">${esc(x.risk)}</span></td><td><span class="buffer-value ${Number(slack)<0?'negative':''}">${esc(buffer)}</span></td><td><div class="priority-reason">${esc(x.recommended_action||x.risk_reason||'Review connection details')}</div></td><td><button class="btn-light btn-small priority-action" onclick="openPriorityBag('${esc(x.tag)}')">Open</button></td></tr>`}).join('')||'<tr><td colspan="6" class="empty">No active bags in the current view.</td></tr>'}
function openPriorityBag(tag){$('opsBagTag').value=tag;loadBagHistory();$('bagOps').scrollIntoView({behavior:'smooth',block:'start'});document.querySelectorAll('.task-section').forEach(x=>x.classList.remove('task-active'));$('bagOps').classList.add('task-active')}
async function loadBags(){try{let rows=await api('/api/bags?q='+encodeURIComponent($('search').value));$('matched').textContent=rows.filter(x=>x.risk==='LOW').length;$('high').textContent=rows.filter(x=>x.risk==='HIGH'||x.risk==='MEDIUM').length;updateSelectOptions('airportFilter',[...new Set(rows.map(x=>(x.transfer_airport||'').trim()).filter(Boolean))].sort(),'All airports');updateSelectOptions('flightFilter',[...new Set(rows.map(x=>(x.onward_flight||'').trim()).filter(Boolean))].sort(),'All onward flights');let risk=$('riskFilter').value,status=$('statusFilter').value,airport=$('airportFilter').value,flight=$('flightFilter').value;if(risk)rows=rows.filter(x=>x.risk===risk);if(status)rows=rows.filter(x=>x.status===status);if(airport)rows=rows.filter(x=>(x.transfer_airport||'')===airport);if(flight)rows=rows.filter(x=>(x.onward_flight||'')===flight);renderPriorityQueue(rows);$('bagCount').textContent=rows.length+' records';$('bags').innerHTML=rows.map(x=>`<tr class="${x.risk==='HIGH'?'riskrow':''}"><td><div class="bagid">${esc(x.tag)}</div><div class="passenger">${esc(x.passenger||'Passenger not specified')}</div></td><td><b>${esc(x.onward_flight||'—')}</b><div class="passenger">${esc(x.transfer_airport||'Airport not set')} · ${esc(x.airline||'Airline not set')} · MCT ${Number(x.mct_minutes||60)} min</div></td><td>${progressFor(x)}</td><td>${esc(x.last_location||'—')}</td><td><span class="status">${esc(x.status)}</span></td><td><span class="risk ${esc(x.risk)}">${esc(x.risk)}</span><div class="passenger" title="${esc(x.risk_reason||'')}" style="max-width:230px;white-space:normal">${esc(x.risk_reason||'Assessment pending')}</div><div class="passenger" style="max-width:230px;white-space:normal"><b>Next:</b> ${esc(x.recommended_action||'Confirm connection details')}</div></td><td>${esc(x.assigned_to||'Unassigned')}</td><td>${currentUser&&currentUser.role!=='Operator'?`<button class="btn-light btn-small" onclick="prioritiseBag('${esc(x.tag)}')">Prioritise</button>`:'—'}</td></tr>`).join('')||'<tr><td colspan="8" class="empty">No baggage records match these filters.</td></tr>';$('bagStatus').textContent='Showing '+rows.length+' baggage record(s). Airport and flight filters apply to the current search results.'}catch(e){$('bagStatus').textContent=e.message;$('pulseStatus').textContent='Could not load operational priorities: '+e.message}}
async function loadAlerts(){let rows=await api('/api/alerts');$('alertCount').textContent=rows.length+' active';$('alertList').innerHTML=rows.map(x=>`<div class="alert-item"><div class="alerttop"><span class="risk ${esc(x.severity)}">${esc(x.severity)} RISK</span><span class="alertbag">${esc(x.bag_tag)}</span></div><div class="alertmsg">${esc(x.message)}</div><div class="alerttime">${fmt(x.created_at)}</div>${currentUser&&currentUser.role!=='Operator'?`<div class="alert-actions"><button class="textbtn" onclick="prioritiseBag('${esc(x.bag_tag)}')">Prioritise bag →</button><button class="textbtn resolve" onclick="resolveAlert(${x.id})">Resolve alert</button></div>`:''}</div>`).join('')||'<div class="alert-empty">✓ No active connection alerts.<br>All monitored bags are clear.</div>'}
let historyItems=[];
async function loadHistory(){try{historyItems=await api('/api/history?limit=150');renderHistory()}catch(e){$('historyBody').innerHTML='<div class="empty">'+esc(e.message)+'</div>'}}
function renderHistory(){const term=($('historySearch')?.value||'').trim().toLowerCase(),type=$('historyType')?.value||'All';let rows=historyItems.filter(x=>(type==='All'||x.category===type)&&(!term||[x.bag_tag,x.event,x.description,x.location,x.actor].join(' ').toLowerCase().includes(term)));$('historyCount').textContent=rows.length+' EVENTS';$('historyBody').innerHTML=rows.map((x,i)=>`<details class="history-entry"><summary><span class="history-kind">${esc(x.category||'Baggage')}</span><span class="history-bag">${esc(x.bag_tag||'—')}</span><span class="history-event">${esc(x.event||'Activity')}</span><span class="history-time">${fmt(x.created_at)}</span></summary><div class="history-details"><div><b>DETAILS</b><span>${esc(x.description||'—')}</span></div><div><b>LOCATION / METHOD</b><span>${esc(x.location||'—')}</span></div><div><b>USER · TIME (UTC)</b><span>${esc(x.actor||'—')} · ${fmt(x.created_at)}</span></div></div></details>`).join('')||'<div class="empty">No activity matches this search.</div>'}
async function loadFlights(){let rows=await api('/api/flights');const today=new Date().toISOString().slice(0,10);$('flightsToday').textContent=rows.filter(x=>{const d=new Date(x.departure);return !Number.isNaN(d.getTime())&&d.toISOString().slice(0,10)===today}).length;$('flightsBody').innerHTML=rows.map(x=>`<tr><td><b>${esc(x.flight_no)}</b></td><td>${esc(x.destination)}</td><td>${fmt(x.departure)}</td><td><span class="flight-status">${esc(x.status)}</span></td></tr>`).join('')||'<tr><td colspan="4" class="empty">No flights available.</td></tr>'}

async function loadMctRules(){if(!currentUser||!['Admin','Supervisor'].includes(currentUser.role))return;const rows=await api('/api/mct-rules');$('mctRulesPanel').style.display='block';$('navMctRules').style.display='flex';$('mctRulesBody').innerHTML=rows.map(x=>`<tr><td><b>${esc(x.airport_code)}</b></td><td>${esc(x.airline)}</td><td>${esc(x.connection_type)}</td><td>${x.mct_minutes} min</td><td>${x.active?'Active':'Disabled'}</td><td><button class="btn-light btn-small" onclick="editMctRule(${x.id},${x.mct_minutes})">Edit MCT</button> <button class="btn-light btn-small" onclick="toggleMctRule(${x.id},${x.active?0:1})">${x.active?'Disable':'Enable'}</button></td></tr>`).join('')||'<tr><td colspan="6" class="empty">No MCT rules configured yet.</td></tr>'}
async function editMctRule(id,current){const v=prompt('Enter new MCT minutes (15–240):',String(current));if(v===null)return;const n=Number(v);if(!Number.isInteger(n)||n<15||n>240){alert('MCT must be a whole number from 15 to 240.');return}try{await api('/api/mct-rules/'+id,{method:'PATCH',body:JSON.stringify({mct_minutes:n})});await loadMctRules()}catch(e){alert(e.message)}}
async function toggleMctRule(id,active){try{await api('/api/mct-rules/'+id,{method:'PATCH',body:JSON.stringify({active:Boolean(active)})});await loadMctRules()}catch(e){alert(e.message)}}
$('mctRuleForm').addEventListener('submit',async e=>{e.preventDefault();const d=Object.fromEntries(new FormData(e.target).entries());d.mct_minutes=Number(d.mct_minutes);try{await api('/api/mct-rules',{method:'POST',body:JSON.stringify(d)});$('mctRuleStatus').textContent='MCT rule saved. Recalculate risk to apply updated rules to existing bags.';$('mctRuleStatus').className='statusmsg good';e.target.reset();e.target.elements.airline.value='*';await loadMctRules()}catch(err){$('mctRuleStatus').textContent=err.message;$('mctRuleStatus').className='statusmsg bad'}});
async function loadUsers(){if(!currentUser||currentUser.role!=='Admin')return;let rows=await api('/api/users');$('userAdminPanel').style.display='block';$('navUsers').style.display='flex';$('usersBody').innerHTML=rows.map(x=>`<tr><td><b>${esc(x.username)}</b></td><td>${esc(x.email||'Not set')}<div class="passenger">${x.email_verified?'Verified':'Not verified'}</div><button class="textbtn" onclick="setUserEmail(${x.id})">Edit email</button></td><td>${esc(x.role)}</td><td>${x.active?'Active':'Disabled'}</td><td>${fmt(x.created_at)}</td><td><button class="btn-light btn-small" onclick="toggleUser(${x.id},${x.active?0:1})">${x.active?'Disable':'Enable'}</button></td></tr>`).join('')}
async function loadOperators(){if(!currentUser||!['Admin','Supervisor'].includes(currentUser.role))return;try{const rows=await api('/api/operators');$('assignmentOperator').innerHTML='<option value="">Select active operator</option>'+rows.map(x=>`<option value="${esc(x.username)}">${esc(x.username)}</option>`).join('');$('taskAssignments').style.display='block'}catch(e){$('assignmentStatus').textContent=e.message}}
$('assignmentForm').addEventListener('submit',async e=>{e.preventDefault();const tag=$('assignmentBagTag').value.trim(),username=$('assignmentOperator').value;if(!tag||!username)return;try{await api('/api/bags/'+encodeURIComponent(tag)+'/assign-operator',{method:'POST',body:JSON.stringify({username})});$('assignmentStatus').textContent='Bag assigned to '+username+'.';$('assignmentStatus').className='statusmsg good';e.target.reset();await refreshAll()}catch(err){$('assignmentStatus').textContent=err.message;$('assignmentStatus').className='statusmsg bad'}});
async function toggleUser(id,active){try{await api('/api/users/'+id+'/active?active='+Boolean(active),{method:'PATCH'});await loadUsers()}catch(e){alert(e.message)}}
async function setUserEmail(id){const email=prompt('Enter the user recovery email address:');if(email===null||!email.trim())return;try{const d=await api('/api/users/'+id+'/email',{method:'PATCH',body:JSON.stringify({email:email.trim()})});alert(d.message);await loadUsers()}catch(e){alert(e.message)}}
$('userForm').addEventListener('submit',async e=>{e.preventDefault();const d=Object.fromEntries(new FormData(e.target).entries());try{const result=await api('/api/users',{method:'POST',body:JSON.stringify(d)});$('userStatus').textContent='User created. '+(result.email_message||'');$('userStatus').className='statusmsg good';e.target.reset();await loadUsers()}catch(err){$('userStatus').textContent=err.message;$('userStatus').className='statusmsg bad'}});
async function refreshAll(){try{await Promise.all([loadOverview(),loadBags(),loadAlerts(),loadHistory(),loadFlights(),loadOperators(),loadUsers(),loadMctRules()]);if(navigator.onLine)await syncPendingScans()}catch(e){console.error(e)}}
async function prioritiseBag(tag){try{await api('/api/bags/'+encodeURIComponent(tag)+'/prioritise',{method:'POST'});await refreshAll()}catch(e){alert(e.message)}}
async function resolveAlert(id){try{await api('/api/alerts/'+id+'/resolve',{method:'POST'});await refreshAll()}catch(e){alert(e.message)}}
async function recalculate(){try{let r=await api('/api/risk/recalculate',{method:'POST'});alert(r.message+'\nAssessed: '+r.assessed_bags+'\nHigh: '+r.high_risk+' · Medium: '+r.medium_risk+' · Low: '+r.low_risk+'\n'+r.method);await refreshAll()}catch(e){alert(e.message)}}
$('bagForm').addEventListener('submit',async e=>{e.preventDefault();let data=Object.fromEntries(new FormData(e.target).entries());try{await api('/api/bags',{method:'POST',body:JSON.stringify(data)});$('formStatus').textContent='Bag registered successfully.';$('formStatus').className='statusmsg good';e.target.reset();await refreshAll()}catch(err){$('formStatus').textContent=err.message;$('formStatus').className='statusmsg bad'}});

async function assignFlight(){const tag=$('opsBagTag').value.trim(),flight=$('opsFlightNo').value.trim();if(!tag||!flight){$('opsStatus').textContent='Enter a bag tag and flight number.';return}try{await api('/api/bags/'+encodeURIComponent(tag)+'/assign-flight',{method:'POST',body:JSON.stringify({flight_no:flight})});$('opsStatus').textContent='Flight assigned.';$('opsStatus').className='statusmsg good';await loadBagHistory();await refreshAll()}catch(e){$('opsStatus').textContent=e.message;$('opsStatus').className='statusmsg bad'}}
async function confirmTransfer(){const tag=$('opsBagTag').value.trim();if(!tag)return alert('Enter a bag tag first.');try{await api('/api/bags/'+encodeURIComponent(tag)+'/transfer-confirm',{method:'POST',body:JSON.stringify({location:$('transferLocation').value})});$('opsStatus').textContent='Transfer confirmed.';$('opsStatus').className='statusmsg good';await loadBagHistory();await refreshAll()}catch(e){$('opsStatus').textContent=e.message;$('opsStatus').className='statusmsg bad'}}
async function verifyLoading(){const tag=$('opsBagTag').value.trim();if(!tag)return alert('Enter a bag tag first.');try{await api('/api/bags/'+encodeURIComponent(tag)+'/loading-verify',{method:'POST',body:JSON.stringify({location:$('loadingLocation').value})});$('opsStatus').textContent='Loading verified.';$('opsStatus').className='statusmsg good';await loadBagHistory();await refreshAll()}catch(e){$('opsStatus').textContent=e.message;$('opsStatus').className='statusmsg bad'}}
async function showBagQR(){const tag=$('opsBagTag').value.trim();if(!tag)return alert('Enter a bag tag first.');try{const r=await fetch('/api/bags/'+encodeURIComponent(tag)+'/qr',{headers:{Authorization:'Bearer '+authToken}});if(!r.ok){const d=await r.json();throw new Error(d.detail||'QR generation failed')}const blob=await r.blob();const img=document.createElement('img');img.alt='Bag QR code';img.src=URL.createObjectURL(blob);$('qrBox').innerHTML='';$('qrBox').appendChild(img)}catch(e){$('opsStatus').textContent=e.message;$('opsStatus').className='statusmsg bad'}}
async function loadBagHistory(){const tag=$('opsBagTag').value.trim();if(!tag)return;try{const d=await api('/api/bags/'+encodeURIComponent(tag)+'/history');const b=d.bag||{};$('bagTimelineSummary').textContent=(b.status||'UNKNOWN')+' · '+(b.last_location||'Location unknown');const events=[...(d.timeline||[])].sort((a,b)=>String(b.created_at||'').localeCompare(String(a.created_at||'')));$('bagTimeline').innerHTML=events.map(x=>`<div class="timeline-item"><div class="timeline-title">${esc(x.event_type||'SCAN')} · ${esc(x.description||'')}</div><div class="timeline-meta">${esc(x.location||'Location not recorded')} · ${fmt(x.created_at)}${x.actor?' · '+esc(x.actor):''}</div></div>`).join('')||'<div class="alert-empty">No history recorded yet.</div>'}catch(e){$('bagTimelineSummary').textContent='NOT FOUND';$('bagTimeline').innerHTML='<div class="alert-empty">'+esc(e.message)+'</div>'}}
let scanStream=null,scanLoop=null,lastDetectedTag='',lastDetectedAt=0;const SCAN_QUEUE_KEY='wingstrack_pending_scans_v1';function pendingScans(){try{return JSON.parse(localStorage.getItem(SCAN_QUEUE_KEY)||'[]')}catch(e){return []}}function updateScanQueueStatus(){const n=pendingScans().length;$('scanQueueStatus').textContent='Offline scan queue: '+n+' pending'+(navigator.onLine?' · Online':' · Offline');}async function submitScanRecord(record){const safeRecord={...record,event_id:record.event_id||(window.crypto&&crypto.randomUUID?crypto.randomUUID():('scan-'+Date.now()+'-'+Math.random().toString(36).slice(2)))};try{await api('/api/scans',{method:'POST',body:JSON.stringify(safeRecord)});return true}catch(e){if(!navigator.onLine||e instanceof TypeError){const q=pendingScans();q.push({...safeRecord,queued_at:new Date().toISOString()});localStorage.setItem(SCAN_QUEUE_KEY,JSON.stringify(q));updateScanQueueStatus();return false}throw e}}async function syncPendingScans(){if(!navigator.onLine)return;const q=pendingScans();if(!q.length){updateScanQueueStatus();return}let i=0;for(;i<q.length;i++){const item=q[i];try{await api('/api/scans',{method:'POST',body:JSON.stringify({bag_tag:item.bag_tag,location:item.location,event:item.event,event_id:item.event_id||('legacy-'+item.queued_at+'-'+item.bag_tag)})})}catch(e){break}}const remaining=q.slice(i);if(remaining.length)localStorage.setItem(SCAN_QUEUE_KEY,JSON.stringify(remaining));else localStorage.removeItem(SCAN_QUEUE_KEY);updateScanQueueStatus();if(i>0){await loadHistory();await loadBags()}}async function recordScanForTag(tag){const clean=String(tag||'').trim();if(!clean)return;$('opsBagTag').value=clean;const record={bag_tag:clean,location:$('scanLocation').value.trim()||'Unknown location',event:$('scanEvent').value||'Bag scanned'};try{const online=await submitScanRecord(record);$('opsStatus').textContent=online?'Scan recorded for '+clean:'Scan saved on this device and will sync when online.';$('opsStatus').className='statusmsg '+(online?'good':'');await loadBagHistory();if(online){await loadHistory();await loadBags()}}catch(e){$('opsStatus').textContent=e.message;$('opsStatus').className='statusmsg bad'}updateScanQueueStatus()}async function recordManualScan(){await recordScanForTag($('opsBagTag').value)}async function startCameraScan(){if(!('BarcodeDetector' in window)){alert('This browser does not support native QR scanning. Enter the bag tag manually or use a QR scanner app.');return}if(!navigator.mediaDevices?.getUserMedia){alert('Camera access requires HTTPS and browser permission.');return}try{const detector=new BarcodeDetector({formats:['qr_code','code_128','ean_13']});scanStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}});const video=$('scanVideo');video.srcObject=scanStream;video.style.display='block';await video.play();scanLoop=setInterval(async()=>{try{const codes=await detector.detect(video);if(codes.length){const tag=String(codes[0].rawValue||'').trim(),now=Date.now();if(tag&&!(tag===lastDetectedTag&&now-lastDetectedAt<8000)){lastDetectedTag=tag;lastDetectedAt=now;stopCameraScan();await recordScanForTag(tag)}}}catch(e){}},500)}catch(e){alert('Camera access unavailable: '+e.message)}}function stopCameraScan(){if(scanLoop)clearInterval(scanLoop);scanLoop=null;if(scanStream)scanStream.getTracks().forEach(t=>t.stop());scanStream=null;$('scanVideo').style.display='none'}window.addEventListener('online',syncPendingScans);window.addEventListener('offline',updateScanQueueStatus);updateScanQueueStatus();
function toggleMobileNav(){const side=document.querySelector('.sidebar'),backdrop=$('navBackdrop'),btn=$('menuToggle');if(!side)return;const open=!side.classList.contains('mobile-open');side.classList.toggle('mobile-open',open);backdrop.classList.toggle('visible',open);document.body.classList.toggle('nav-locked',open);btn.setAttribute('aria-expanded',String(open));btn.setAttribute('aria-label',open?'Close navigation menu':'Open navigation menu');btn.textContent=open?'×':'☰'}
function closeMobileNav(){const side=document.querySelector('.sidebar'),backdrop=$('navBackdrop'),btn=$('menuToggle');if(!side)return;side.classList.remove('mobile-open');backdrop.classList.remove('visible');document.body.classList.remove('nav-locked');if(btn){btn.setAttribute('aria-expanded','false');btn.setAttribute('aria-label','Open navigation menu');btn.textContent='☰'}}
window.addEventListener('keydown',e=>{if(e.key==='Escape')closeMobileNav()});
document.querySelectorAll('.nav a[href^="#"]').forEach(a=>a.addEventListener('click',()=>{document.querySelectorAll('.nav a').forEach(x=>x.classList.remove('active'));a.classList.add('active');closeMobileNav();document.querySelectorAll('.task-section').forEach(x=>x.classList.remove('task-active'));const target=$(a.getAttribute('href').slice(1));if(target){target.classList.add('task-active')}}));

setInterval(()=>{if(authToken&&$('appRoot').style.display!=='none')refreshAll()},60000);
</script></body></html>"""

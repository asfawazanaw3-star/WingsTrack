"""WingsTrack - Intelligent Baggage Connection & Tracking System (Phase 2).

Phase 2 adds: PostgreSQL storage, secure login, roles (admin / supervisor /
operator), user management and an audit log.
"""
import hashlib
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field

log = logging.getLogger("wingstrack")

# ----------------------------------------------------------------- settings
DATABASE_URL = os.environ.get("DATABASE_URL", "")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
SEED_DEMO = os.environ.get("SEED_DEMO", "true").lower() == "true"
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").lower() == "true"
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "8"))
MAX_FAILED_LOGINS = int(os.environ.get("MAX_FAILED_LOGINS", "5"))
LOCK_MINUTES = int(os.environ.get("LOCK_MINUTES", "15"))
SESSION_COOKIE = "wt_session"
ROLE_RANK = {"operator": 1, "supervisor": 2, "admin": 3}

ph = PasswordHasher()
DUMMY_HASH = ph.hash("wingstrack-dummy-password")  # equalises login timing
pool: Optional[ConnectionPool] = None


def db():
    return pool.connection()


# ------------------------------------------------------------------- schema
SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL DEFAULT '',
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin','supervisor','operator')),
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_login_at TIMESTAMPTZ)""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf_token TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        expires_at TIMESTAMPTZ NOT NULL,
        ip TEXT NOT NULL DEFAULT '')""",
    """CREATE TABLE IF NOT EXISTS flights (
        id SERIAL PRIMARY KEY,
        flight_no TEXT UNIQUE NOT NULL,
        destination TEXT NOT NULL,
        departure TIMESTAMPTZ NOT NULL,
        status TEXT NOT NULL DEFAULT 'Scheduled')""",
    """CREATE TABLE IF NOT EXISTS bags (
        id SERIAL PRIMARY KEY,
        tag TEXT UNIQUE NOT NULL,
        passenger TEXT NOT NULL DEFAULT '',
        origin TEXT NOT NULL DEFAULT '',
        onward_flight TEXT NOT NULL DEFAULT '',
        connection_deadline TIMESTAMPTZ,
        status TEXT NOT NULL DEFAULT 'In Transit',
        last_location TEXT NOT NULL DEFAULT 'Transfer Area',
        risk TEXT NOT NULL DEFAULT 'LOW' CHECK (risk IN ('LOW','MEDIUM','HIGH')),
        created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now())""",
    """CREATE TABLE IF NOT EXISTS scans (
        id SERIAL PRIMARY KEY,
        bag_tag TEXT NOT NULL REFERENCES bags(tag) ON DELETE CASCADE,
        location TEXT NOT NULL,
        event TEXT NOT NULL,
        scanned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        scanned_by INTEGER REFERENCES users(id) ON DELETE SET NULL)""",
    """CREATE TABLE IF NOT EXISTS alerts (
        id SERIAL PRIMARY KEY,
        bag_tag TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        resolved BOOLEAN NOT NULL DEFAULT FALSE,
        resolved_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        resolved_at TIMESTAMPTZ)""",
    """CREATE TABLE IF NOT EXISTS audit_logs (
        id BIGSERIAL PRIMARY KEY,
        at TIMESTAMPTZ NOT NULL DEFAULT now(),
        user_id INTEGER,
        username TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        entity TEXT NOT NULL DEFAULT '',
        entity_id TEXT NOT NULL DEFAULT '',
        details JSONB NOT NULL DEFAULT '{}'::jsonb,
        ip TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS idx_bags_risk ON bags(risk)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_open ON alerts(resolved)",
    "CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_logs(at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at)",
]


def audit(con, user, action, entity="", entity_id="", details=None, ip="", username=None):
    """Write an audit row on the caller's connection (same transaction as the action)."""
    con.execute(
        """INSERT INTO audit_logs(user_id,username,action,entity,entity_id,details,ip)
           VALUES(%s,%s,%s,%s,%s,%s,%s)""",
        (user["id"] if user else None,
         username if username is not None else (user["username"] if user else ""),
         action, entity, str(entity_id), Jsonb(details or {}), ip))


def seed_demo(con):
    if con.execute("SELECT 1 FROM flights LIMIT 1").fetchone():
        return
    now = datetime.now(timezone.utc)
    m = lambda x: now + timedelta(minutes=x)
    con.executemany(
        "INSERT INTO flights(flight_no,destination,departure,status) VALUES(%s,%s,%s,%s)",
        [("ET302", "Nairobi", m(55), "Boarding"), ("ET920", "London", m(110), "Scheduled"),
         ("ET612", "Dubai", m(35), "Boarding"), ("ET840", "Johannesburg", m(180), "Scheduled")])
    con.executemany(
        """INSERT INTO bags(tag,passenger,origin,onward_flight,connection_deadline,status,last_location,risk)
           VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
        [("ET123456789", "Demo Passenger 01", "Bahir Dar", "ET302", m(42), "In Transit", "Transfer Belt 2", "HIGH"),
         ("ET123456790", "Demo Passenger 02", "Gondar", "ET920", m(95), "Matched", "Sorting Area A", "LOW"),
         ("ET123456791", "Demo Passenger 03", "Mekelle", "ET612", m(25), "In Transit", "Transfer Belt 1", "HIGH"),
         ("ET123456792", "Demo Passenger 04", "Hawassa", "ET840", m(160), "Matched", "Transfer Area", "LOW"),
         ("ET123456793", "Demo Passenger 05", "Dire Dawa", "ET302", m(48), "Awaiting Scan", "Arrival Hall", "MEDIUM")])
    con.executemany(
        "INSERT INTO scans(bag_tag,location,event) VALUES(%s,%s,%s)",
        [("ET123456789", "Transfer Belt 2", "Bag received at transfer"),
         ("ET123456790", "Sorting Area A", "Matched to onward flight"),
         ("ET123456791", "Transfer Belt 1", "Connection risk detected")])
    con.executemany(
        "INSERT INTO alerts(bag_tag,severity,message) VALUES(%s,%s,%s)",
        [("ET123456789", "HIGH", "Tight connection: immediate handling required"),
         ("ET123456791", "HIGH", "Bag may miss onward flight ET612")])


def bootstrap_admin(con):
    if con.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        return
    pw = os.environ.get("ADMIN_PASSWORD", "")
    if not pw:
        log.warning("No users exist. Set ADMIN_USERNAME, ADMIN_EMAIL and ADMIN_PASSWORD "
                    "environment variables and restart to create the first admin.")
        return
    problem = password_problem(pw)
    if problem:
        log.error("ADMIN_PASSWORD rejected: %s", problem)
        return
    username = os.environ.get("ADMIN_USERNAME", "admin").strip().lower()
    email = os.environ.get("ADMIN_EMAIL", "admin@example.com").strip().lower()
    row = con.execute(
        """INSERT INTO users(username,email,full_name,password_hash,role,must_change_password)
           VALUES(%s,%s,'System Administrator',%s,'admin',TRUE) RETURNING id""",
        (username, email, ph.hash(pw))).fetchone()
    audit(con, None, "user.bootstrap_admin", "user", row["id"], {"username": username}, username="system")
    log.info("First admin '%s' created. A password change is required at first login.", username)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global pool
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not set. Provide a PostgreSQL connection string.")
    pool = ConnectionPool(DATABASE_URL, min_size=1, max_size=5, open=False,
                          kwargs={"row_factory": dict_row})
    pool.open(wait=True, timeout=30)
    with db() as con:
        for stmt in SCHEMA:
            con.execute(stmt)
        bootstrap_admin(con)
        if SEED_DEMO:
            seed_demo(con)
    yield
    pool.close()


ENABLE_DOCS = os.environ.get("ENABLE_DOCS", "false").lower() == "true"
app = FastAPI(title="WingsTrack", version="2.0.0",
              description="Intelligent Baggage Connection & Tracking System",
              lifespan=lifespan,
              docs_url="/docs" if ENABLE_DOCS else None,
              redoc_url=None, openapi_url="/openapi.json" if ENABLE_DOCS else None)

CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    if not ENABLE_DOCS:
        resp.headers["Content-Security-Policy"] = CSP
    if request.url.path.startswith("/api"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# --------------------------------------------------------------------- auth
def hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return (fwd.split(",")[0].strip() or (request.client.host if request.client else ""))[:64]


def password_problem(pw: str) -> Optional[str]:
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if len(pw) > 128:
        return "Password is too long (max 128)."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Password must contain at least one letter and one digit."
    return None


def public_user(u: dict) -> dict:
    return {k: u[k] for k in ("id", "username", "email", "full_name", "role", "is_active",
                              "must_change_password", "created_at", "last_login_at")}


def current_user(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "Not authenticated")
    with db() as con:
        row = con.execute(
            """SELECT u.*, s.csrf_token FROM sessions s JOIN users u ON u.id=s.user_id
               WHERE s.token_hash=%s AND s.expires_at>now()""", (hash_token(token),)).fetchone()
    if not row or not row["is_active"]:
        raise HTTPException(401, "Session expired. Please sign in again.")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if not secrets.compare_digest(request.headers.get("x-csrf-token", ""), row["csrf_token"]):
            raise HTTPException(403, "Invalid CSRF token")
    row["ip"] = client_ip(request)
    return row


def require(min_role: str = "operator", allow_pending_pw: bool = False):
    def dep(user: dict = Depends(current_user)) -> dict:
        if user["must_change_password"] and not allow_pending_pw:
            raise HTTPException(403, "You must change your temporary password first.")
        if ROLE_RANK[user["role"]] < ROLE_RANK[min_role]:
            raise HTTPException(403, "You do not have permission for this action.")
        return user
    return dep


class LoginIn(BaseModel):
    identifier: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request, response: Response):
    ident = body.identifier.strip().lower()
    ip = client_ip(request)
    now = datetime.now(timezone.utc)
    result = None
    with db() as con:
        u = con.execute("SELECT * FROM users WHERE username=%s OR email=%s", (ident, ident)).fetchone()
        locked = bool(u and u["locked_until"] and u["locked_until"] > now)
        ok = False
        if u and u["is_active"] and not locked:
            try:
                ok = ph.verify(u["password_hash"], body.password)
            except (VerifyMismatchError, InvalidHashError):
                ok = False
        else:
            try:
                ph.verify(DUMMY_HASH, body.password)
            except Exception:
                pass
        if ok:
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
            con.execute("DELETE FROM sessions WHERE expires_at<now()")
            con.execute("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at,ip) VALUES(%s,%s,%s,%s,%s)",
                        (hash_token(token), u["id"], csrf, now + timedelta(hours=SESSION_HOURS), ip))
            con.execute("UPDATE users SET failed_attempts=0, locked_until=NULL, last_login_at=%s WHERE id=%s",
                        (now, u["id"]))
            audit(con, u, "auth.login", "user", u["id"], ip=ip)
            result = (token, csrf, u)
        else:
            if u and not locked:
                fails = u["failed_attempts"] + 1
                lock = now + timedelta(minutes=LOCK_MINUTES) if fails >= MAX_FAILED_LOGINS else None
                con.execute("UPDATE users SET failed_attempts=%s, locked_until=%s WHERE id=%s",
                            (0 if lock else fails, lock, u["id"]))
            reason = "locked" if locked else ("inactive" if u and not u["is_active"] else "bad_credentials")
            audit(con, u, "auth.login_failed", "user", u["id"] if u else "",
                  {"reason": reason}, ip=ip, username=ident[:80])
    if not result:
        raise HTTPException(401, "Invalid credentials, or the account is temporarily locked.")
    token, csrf, u = result
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True,
                        secure=COOKIE_SECURE, samesite="strict", path="/")
    return {"user": public_user(u), "csrf_token": csrf}


@app.get("/api/auth/me")
def me(user: dict = Depends(require("operator", True))):
    return {"user": public_user(user), "csrf_token": user["csrf_token"]}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, user: dict = Depends(require("operator", True))):
    with db() as con:
        con.execute("DELETE FROM sessions WHERE token_hash=%s", (hash_token(request.cookies.get(SESSION_COOKIE, "")),))
        audit(con, user, "auth.logout", "user", user["id"], ip=user["ip"])
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"message": "Signed out"}


@app.post("/api/auth/change-password")
def change_password(body: PasswordChangeIn, request: Request, user: dict = Depends(require("operator", True))):
    problem = password_problem(body.new_password)
    if not problem and user["username"] in body.new_password.lower():
        problem = "Password must not contain your username."
    if not problem and body.new_password == body.current_password:
        problem = "New password must be different from the current one."
    if problem:
        raise HTTPException(422, problem)
    try:
        ph.verify(user["password_hash"], body.current_password)
    except (VerifyMismatchError, InvalidHashError):
        raise HTTPException(403, "Current password is incorrect.")
    with db() as con:
        con.execute("UPDATE users SET password_hash=%s, must_change_password=FALSE WHERE id=%s",
                    (ph.hash(body.new_password), user["id"]))
        con.execute("DELETE FROM sessions WHERE user_id=%s AND token_hash<>%s",
                    (user["id"], hash_token(request.cookies.get(SESSION_COOKIE, ""))))
        audit(con, user, "auth.password_changed", "user", user["id"], ip=user["ip"])
    return {"message": "Password changed"}


# ---------------------------------------------------------- user management
class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(default="", max_length=120)
    role: Literal["admin", "supervisor", "operator"] = "operator"
    password: str = Field(default="", max_length=128)


class UserUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, max_length=120)
    email: Optional[str] = Field(default=None, max_length=254)
    role: Optional[Literal["admin", "supervisor", "operator"]] = None
    is_active: Optional[bool] = None


USERNAME_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def temp_password() -> str:
    return secrets.token_urlsafe(9) + "7a"  # always contains a digit and a letter


def active_admin_count(con) -> int:
    return con.execute("SELECT COUNT(*) AS n FROM users WHERE role='admin' AND is_active").fetchone()["n"]


@app.get("/api/users")
def list_users(user: dict = Depends(require("admin"))):
    with db() as con:
        rows = con.execute("SELECT * FROM users ORDER BY id").fetchall()
    return [public_user(r) for r in rows]


@app.post("/api/users")
def create_user(body: UserCreate, user: dict = Depends(require("admin"))):
    username, email = body.username.strip().lower(), body.email.strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(422, "Username: 3-32 characters, letters, digits, dot, dash or underscore.")
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address.")
    pw = body.password or temp_password()
    problem = password_problem(pw)
    if problem:
        raise HTTPException(422, problem)
    try:
        with db() as con:
            row = con.execute(
                """INSERT INTO users(username,email,full_name,password_hash,role,must_change_password)
                   VALUES(%s,%s,%s,%s,%s,TRUE) RETURNING *""",
                (username, email, body.full_name.strip(), ph.hash(pw), body.role)).fetchone()
            audit(con, user, "user.create", "user", row["id"],
                  {"username": username, "role": body.role}, ip=user["ip"])
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "That username or email already exists.")
    return {"user": public_user(row), "temporary_password": pw}


@app.patch("/api/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, user: dict = Depends(require("admin"))):
    changes = body.model_dump(exclude_none=True)
    if "email" in changes:
        changes["email"] = changes["email"].strip().lower()
        if not EMAIL_RE.match(changes["email"]):
            raise HTTPException(422, "Enter a valid email address.")
    if "full_name" in changes:
        changes["full_name"] = changes["full_name"].strip()
    if not changes:
        raise HTTPException(422, "Nothing to update.")
    if user_id == user["id"] and ("role" in changes or "is_active" in changes):
        raise HTTPException(409, "You cannot change your own role or active status.")
    try:
        with db() as con:
            target = con.execute("SELECT * FROM users WHERE id=%s FOR UPDATE", (user_id,)).fetchone()
            if not target:
                raise HTTPException(404, "User not found.")
            loses_admin = target["role"] == "admin" and target["is_active"] and (
                changes.get("role", "admin") != "admin" or changes.get("is_active", True) is False)
            if loses_admin and active_admin_count(con) <= 1:
                raise HTTPException(409, "At least one active admin must remain.")
            sets = ", ".join(f"{k}=%s" for k in changes)
            con.execute(f"UPDATE users SET {sets} WHERE id=%s", (*changes.values(), user_id))
            if changes.get("is_active") is False or "role" in changes:
                con.execute("DELETE FROM sessions WHERE user_id=%s", (user_id,))
            audit(con, user, "user.update", "user", user_id,
                  {"username": target["username"],
                   "changes": {k: {"from": target[k], "to": v} for k, v in changes.items()}}, ip=user["ip"])
            row = con.execute("SELECT * FROM users WHERE id=%s", (user_id,)).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "That email already exists.")
    return public_user(row)


@app.post("/api/users/{user_id}/reset-password")
def reset_password(user_id: int, user: dict = Depends(require("admin"))):
    if user_id == user["id"]:
        raise HTTPException(409, "Use 'change password' for your own account.")
    pw = temp_password()
    with db() as con:
        target = con.execute("SELECT username FROM users WHERE id=%s", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "User not found.")
        con.execute("""UPDATE users SET password_hash=%s, must_change_password=TRUE,
                       failed_attempts=0, locked_until=NULL WHERE id=%s""", (ph.hash(pw), user_id))
        con.execute("DELETE FROM sessions WHERE user_id=%s", (user_id,))
        audit(con, user, "user.reset_password", "user", user_id, {"username": target["username"]}, ip=user["ip"])
    return {"temporary_password": pw}


@app.get("/api/audit")
def list_audit(q: str = "", limit: int = 100, user: dict = Depends(require("admin"))):
    limit = max(1, min(limit, 500))
    like = f"%{q.strip()}%"
    with db() as con:
        rows = con.execute(
            """SELECT * FROM audit_logs WHERE %s='' OR username ILIKE %s OR action ILIKE %s
               OR entity_id ILIKE %s ORDER BY id DESC LIMIT %s""",
            (q.strip(), like, like, like, limit)).fetchall()
    return rows


# ------------------------------------------------------------ operations API
class BagCreate(BaseModel):
    tag: str = Field(min_length=1, max_length=64)
    passenger: str = Field(default="", max_length=120)
    origin: str = Field(default="", max_length=120)
    onward_flight: str = Field(default="", max_length=16)
    connection_deadline: str = Field(default="", max_length=40)
    last_location: str = Field(default="Transfer Area", max_length=120)


class ScanCreate(BaseModel):
    bag_tag: str = Field(min_length=1, max_length=64)
    location: str = Field(min_length=1, max_length=120)
    event: str = Field(default="Bag scanned", max_length=160)


@app.get("/", response_class=HTMLResponse)
def home():
    return HTML


@app.get("/health")
def health():
    try:
        with db() as con:
            con.execute("SELECT 1")
        return {"status": "ok", "service": "WingsTrack"}
    except Exception:
        raise HTTPException(503, "Database unavailable")


@app.get("/api/overview")
def overview(user: dict = Depends(require("operator"))):
    with db() as con:
        r = con.execute("""SELECT COUNT(*) AS total,
            COUNT(*) FILTER (WHERE status='Matched') AS matched,
            COUNT(*) FILTER (WHERE risk='HIGH') AS high FROM bags""").fetchone()
        active = con.execute("SELECT COUNT(*) AS n FROM alerts WHERE NOT resolved").fetchone()["n"]
    total = r["total"]
    return {"total_bags": total, "matched_bags": r["matched"], "high_risk": r["high"],
            "active_alerts": active, "match_rate": round(r["matched"] / total * 100, 1) if total else 0}


@app.get("/api/bags")
def list_bags(q: str = "", user: dict = Depends(require("operator"))):
    like = f"%{q}%"
    with db() as con:
        if q:
            return con.execute("""SELECT * FROM bags WHERE tag ILIKE %s OR passenger ILIKE %s
                                  OR onward_flight ILIKE %s ORDER BY id DESC""", (like, like, like)).fetchall()
        return con.execute("SELECT * FROM bags ORDER BY id DESC").fetchall()


@app.post("/api/bags")
def create_bag(bag: BagCreate, user: dict = Depends(require("operator"))):
    deadline = None
    if bag.connection_deadline.strip():
        try:
            deadline = datetime.fromisoformat(bag.connection_deadline.strip().replace("Z", "+00:00"))
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
        except ValueError:
            raise HTTPException(422, "Connection deadline must be an ISO date-time, e.g. 2026-12-20T14:30")
    tag = bag.tag.strip()
    try:
        with db() as con:
            con.execute("""INSERT INTO bags(tag,passenger,origin,onward_flight,connection_deadline,
                           last_location,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s)""",
                        (tag, bag.passenger.strip(), bag.origin.strip(), bag.onward_flight.strip().upper(),
                         deadline, bag.last_location.strip() or "Transfer Area", user["id"]))
            audit(con, user, "bag.create", "bag", tag, {"onward_flight": bag.onward_flight}, ip=user["ip"])
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "This bag tag already exists")
    return {"message": "Bag registered", "tag": tag}


@app.post("/api/scans")
def add_scan(scan: ScanCreate, user: dict = Depends(require("operator"))):
    with db() as con:
        if not con.execute("SELECT 1 FROM bags WHERE tag=%s", (scan.bag_tag,)).fetchone():
            raise HTTPException(404, "Bag tag not found")
        con.execute("INSERT INTO scans(bag_tag,location,event,scanned_by) VALUES(%s,%s,%s,%s)",
                    (scan.bag_tag, scan.location, scan.event, user["id"]))
        con.execute("UPDATE bags SET last_location=%s, updated_at=now() WHERE tag=%s", (scan.location, scan.bag_tag))
        audit(con, user, "scan.create", "bag", scan.bag_tag, {"location": scan.location, "event": scan.event}, ip=user["ip"])
    return {"message": "Scan recorded"}


@app.get("/api/scans")
def list_scans(user: dict = Depends(require("operator"))):
    with db() as con:
        return con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 100").fetchall()


@app.get("/api/flights")
def list_flights(user: dict = Depends(require("operator"))):
    with db() as con:
        return con.execute("SELECT * FROM flights ORDER BY departure").fetchall()


@app.get("/api/alerts")
def list_alerts(user: dict = Depends(require("operator"))):
    with db() as con:
        return con.execute("SELECT * FROM alerts WHERE NOT resolved ORDER BY id DESC").fetchall()


@app.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, user: dict = Depends(require("supervisor"))):
    with db() as con:
        row = con.execute("""UPDATE alerts SET resolved=TRUE, resolved_by=%s, resolved_at=now()
                             WHERE id=%s AND NOT resolved RETURNING bag_tag""", (user["id"], alert_id)).fetchone()
        if not row:
            raise HTTPException(404, "Alert not found or already resolved")
        audit(con, user, "alert.resolve", "alert", alert_id, {"bag_tag": row["bag_tag"]}, ip=user["ip"])
    return {"message": "Alert resolved"}


@app.post("/api/risk/recalculate")
def recalculate_risk(user: dict = Depends(require("supervisor"))):
    now = datetime.now(timezone.utc)
    changed = 0
    with db() as con:
        for bag in con.execute("SELECT * FROM bags").fetchall():
            flight = con.execute("SELECT departure FROM flights WHERE flight_no=%s",
                                 (bag["onward_flight"],)).fetchone()
            risk = "LOW"
            if flight:
                mins = (flight["departure"] - now).total_seconds() / 60
                if mins <= 45 and bag["status"] != "Matched":
                    risk = "HIGH"
                elif mins <= 90 and bag["status"] != "Matched":
                    risk = "MEDIUM"
            if risk != bag["risk"]:
                changed += 1
                con.execute("UPDATE bags SET risk=%s, updated_at=now() WHERE tag=%s", (risk, bag["tag"]))
                if risk == "HIGH":
                    con.execute("INSERT INTO alerts(bag_tag,severity,message) VALUES(%s,'HIGH',%s)",
                                (bag["tag"], "Connection risk recalculated: urgent handling required"))
        audit(con, user, "risk.recalculate", "bag", "*", {"updated_bags": changed}, ip=user["ip"])
    return {"message": "Risk recalculation complete", "updated_bags": changed}


@app.post("/api/bags/{bag_tag}/prioritise")
def prioritise_bag(bag_tag: str, user: dict = Depends(require("supervisor"))):
    with db() as con:
        if not con.execute("UPDATE bags SET risk='HIGH', updated_at=now() WHERE tag=%s RETURNING id",
                           (bag_tag,)).fetchone():
            raise HTTPException(404, "Bag tag not found")
        con.execute("INSERT INTO alerts(bag_tag,severity,message) VALUES(%s,'HIGH',%s)",
                    (bag_tag, f"Manually prioritised by {user['username']}"))
        audit(con, user, "bag.prioritise", "bag", bag_tag, ip=user["ip"])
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
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--ink);font:14px Inter,Arial,sans-serif}.app{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:246px;background:var(--navy);color:#fff;padding:24px 16px;display:flex;flex-direction:column;z-index:5}.brand{display:flex;align-items:center;gap:11px;padding:2px 10px 27px;border-bottom:1px solid rgba(255,255,255,.12)}.brandmark{width:36px;height:36px;border-radius:11px;background:linear-gradient(145deg,#D4BD8D,#A98A50);display:grid;place-items:center;color:var(--navy);font-size:20px;font-weight:800}.brandname{font:700 21px 'Space Grotesk',sans-serif;letter-spacing:-.5px}.brandname span{color:#D4BD8D}.brandtag{font-size:9px;letter-spacing:1.1px;color:#AFC0D0;margin-top:3px}.navlabel{font-size:10px;font-weight:700;letter-spacing:1.3px;color:#8297AA;padding:26px 12px 9px}.nav a{display:flex;align-items:center;gap:12px;padding:11px 13px;border-radius:9px;color:#C5D1DC;text-decoration:none;margin:3px 0;font-weight:500}.nav a.active,.nav a:hover{background:rgba(255,255,255,.11);color:#fff}.nav .ico{width:19px;text-align:center;font-size:16px}.sidebar-bottom{margin-top:auto;padding:15px 12px 4px;border-top:1px solid rgba(255,255,255,.12);color:#AFC0D0;font-size:11px;line-height:1.7}.sidebar-bottom b{color:#E4D4B4}.main{margin-left:246px;min-width:0}.topbar{height:70px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 32px;position:sticky;top:0;z-index:4}.crumb{font-size:12px;color:var(--muted)}.crumb b{color:var(--ink);font-weight:600}.topright{display:flex;align-items:center;gap:13px}.live{display:flex;align-items:center;gap:7px;font-size:11px;color:var(--green);font-weight:700;background:var(--green-bg);padding:7px 10px;border-radius:20px}.dot{width:7px;height:7px;border-radius:50%;background:#22A06B;box-shadow:0 0 0 3px rgba(34,160,107,.13)}.demo{font-size:11px;color:#806B43;background:#F8F3E9;border:1px solid #EDE2CC;border-radius:20px;padding:7px 11px}.avatar{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;background:#E8EFF5;color:var(--navy);font-weight:700;font-size:12px}.content{max-width:1500px;margin:auto;padding:28px 32px 42px}.pagehead{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;flex-wrap:wrap;margin-bottom:23px}.eyebrow{font-size:10px;letter-spacing:1.35px;color:var(--blue);font-weight:800;margin-bottom:7px}.pagehead h1{font:700 27px 'Space Grotesk',sans-serif;letter-spacing:-.7px;color:var(--navy);margin:0 0 6px}.subtitle{color:var(--muted);font-size:13px}.actions{display:flex;gap:9px;flex-wrap:wrap}button{font:600 12px Inter,Arial;cursor:pointer;border:0;border-radius:8px;padding:10px 14px;transition:.15s}button:hover{transform:translateY(-1px)}.btn-primary{background:var(--navy);color:#fff}.btn-primary:hover{background:#1C3C59}.btn-light{background:#fff;color:var(--navy);border:1px solid var(--line)}.btn-blue{background:var(--blue);color:#fff}.btn-small{padding:7px 10px;font-size:11px}.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:19px}.kpi{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:17px 18px;box-shadow:var(--shadow);position:relative;overflow:hidden}.kpi-top{display:flex;align-items:center;justify-content:space-between;color:var(--muted);font-size:11px;font-weight:600}.kpi-icon{width:31px;height:31px;border-radius:9px;display:grid;place-items:center;background:var(--blue-soft);color:var(--blue);font-size:15px}.kpi-num{font:700 29px 'Space Grotesk',sans-serif;color:var(--navy);margin:10px 0 3px}.kpi-foot{font-size:10px;color:var(--muted)}.kpi.alert-kpi .kpi-icon{background:var(--red-bg);color:var(--red)}.kpi.alert-kpi .kpi-num{color:var(--red)}.kpi.match-kpi .kpi-icon{background:var(--green-bg);color:var(--green)}.kpi.risk-kpi .kpi-icon{background:var(--amber-bg);color:var(--amber)}.grid-main{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(290px,.9fr);gap:16px;align-items:start}.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);min-width:0}.panel-head{padding:17px 19px 13px;display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid var(--line)}.panel-title{font:700 15px 'Space Grotesk',sans-serif;color:var(--navy)}.panel-sub{font-size:10px;color:var(--muted);margin-top:4px}.panel-body{padding:15px 18px}.count{font-size:10px;color:var(--muted);background:var(--surface2);border:1px solid var(--line);padding:5px 8px;border-radius:20px}.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:13px}.filters input,.filters select,.formgrid input,.formgrid select{font:12px Inter;background:#fff;color:var(--ink);border:1px solid #DCE4ED;border-radius:8px;padding:9px 11px;outline:none}.filters input:focus,.filters select:focus,.formgrid input:focus,.formgrid select:focus{border-color:#6CB5DE;box-shadow:0 0 0 3px rgba(22,135,201,.09)}.filters input{flex:1;min-width:170px}.filters select{min-width:115px}.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:11px;white-space:nowrap}th{text-align:left;color:#8290A0;font-size:9px;letter-spacing:.65px;font-weight:700;padding:11px 10px;background:#FAFBFD;border-bottom:1px solid var(--line)}td{padding:12px 10px;border-bottom:1px solid #EDF1F5;color:#425267}tbody tr:hover{background:#F8FBFE}tbody tr:last-child td{border-bottom:0}.bagid{font-weight:700;color:var(--navy);font-size:11px}.passenger{font-size:10px;color:#94A0AE;margin-top:3px}.riskrow{background:#FFF9F8!important;box-shadow:inset 3px 0 0 #E36A70}.risk{display:inline-flex;align-items:center;gap:5px;border-radius:20px;padding:5px 8px;font-size:9px;font-weight:800;letter-spacing:.3px}.risk:before{content:'';width:6px;height:6px;border-radius:50%;background:currentColor}.risk.HIGH{background:var(--red-bg);color:var(--red)}.risk.MEDIUM{background:var(--amber-bg);color:var(--amber)}.risk.LOW{background:var(--green-bg);color:var(--green)}.status{font-size:10px;font-weight:600;color:#64748B}.progress{display:flex;align-items:center;gap:3px;width:92px}.progress i{height:4px;flex:1;border-radius:5px;background:#E5EAF0}.progress i.done{background:#39A3D5}.progress-label{font-size:9px;color:#8A97A6;margin-top:4px}.empty{padding:25px!important;text-align:center;color:var(--muted)}.alert-item{padding:12px 0;border-bottom:1px solid #EDF1F5}.alert-item:last-child{border-bottom:0}.alerttop{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:7px}.alertbag{font-size:11px;font-weight:700;color:var(--navy)}.alertmsg{font-size:11px;color:#566579;line-height:1.5}.alerttime{font-size:9px;color:#9AA5B2;margin-top:5px}.alert-actions{display:flex;gap:7px;margin-top:9px}.textbtn{background:transparent;color:var(--blue);padding:3px 0;font-size:10px}.textbtn.resolve{color:#738196}.alert-empty{padding:22px 8px;text-align:center;color:var(--muted);font-size:12px}.lower-grid{display:grid;grid-template-columns:1fr 1.35fr;gap:16px;margin-top:16px}.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:9px}.formgrid input,.formgrid select{width:100%;min-width:0}.formgrid button{grid-column:1/-1}.statusmsg{font-size:10px;margin-top:10px;min-height:14px;color:var(--muted)}.good{color:var(--green)}.bad{color:var(--red)}.flight-status{font-size:10px;font-weight:600;color:#64748B}.footer{color:#9AA5B2;font-size:10px;text-align:center;padding:24px 8px 0;line-height:1.8}.mobile-brand{display:none}
@media(max-width:1100px){.sidebar{width:210px}.main{margin-left:210px}.content{padding:24px 20px}.topbar{padding:0 20px}.grid-main{grid-template-columns:minmax(0,1.5fr) minmax(260px,.9fr)}}
@media(max-width:850px){.sidebar{width:64px;padding:18px 8px}.brand{padding:0 6px 22px}.brandtext,.navlabel,.nav a .navtext,.sidebar-bottom{display:none}.brandmark{width:38px;height:38px}.nav a{justify-content:center;padding:12px 8px}.nav .ico{font-size:18px}.main{margin-left:64px}.grid-main{grid-template-columns:1fr}.lower-grid{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:540px){.topbar{height:58px;padding:0 13px}.crumb{font-size:10px}.demo{display:none}.content{padding:20px 12px 30px}.pagehead h1{font-size:23px}.subtitle{font-size:11px}.kpis{gap:8px}.kpi{padding:13px}.kpi-num{font-size:24px}.kpi-top{font-size:9px}.kpi-foot{font-size:9px}.panel-head{padding:14px}.panel-body{padding:12px}.formgrid{grid-template-columns:1fr}.formgrid button{grid-column:auto}.filters input{min-width:100%;flex-basis:100%}.filters select{flex:1}.actions{width:100%}.actions button{flex:1}.pagehead{margin-bottom:16px}}
[hidden]{display:none!important}
.loginwrap{position:fixed;inset:0;z-index:50;background:linear-gradient(160deg,#0B1B2B,#16314B);display:grid;place-items:center;padding:20px;overflow:auto}
.logincard{background:#fff;border-radius:16px;padding:30px 28px;width:100%;max-width:390px;box-shadow:0 20px 60px rgba(0,0,0,.35)}
.logincard h2{font:700 22px 'Space Grotesk',sans-serif;color:var(--navy);margin:18px 0 4px}
.logincard p{color:var(--muted);font-size:12px;margin:0 0 6px;line-height:1.5}
.logincard label{display:block;font-size:11px;font-weight:600;color:#566579;margin:13px 0 5px}
.logincard input{width:100%;font:14px Inter,Arial;padding:12px;border:1px solid #DCE4ED;border-radius:8px;outline:none}
.logincard input:focus{border-color:#6CB5DE;box-shadow:0 0 0 3px rgba(22,135,201,.12)}
.logincard button{width:100%;margin-top:14px;padding:13px;font-size:13px}
.formerr{color:var(--red);font-size:12px;min-height:16px;margin-top:10px}
.usermenu{display:flex;align-items:center;gap:9px}.uinfo{display:flex;flex-direction:column;line-height:1.35;font-size:11px}.uinfo b{color:var(--navy)}.uinfo span{color:var(--muted);text-transform:capitalize}
select.mini{padding:6px 8px;font-size:11px}
.formgrid3{display:grid;grid-template-columns:repeat(4,1fr) auto;gap:9px;margin-bottom:6px}.formgrid3 input,.formgrid3 select{font:12px Inter;border:1px solid #DCE4ED;border-radius:8px;padding:9px 11px;min-width:0}
@media(max-width:850px){.formgrid3{grid-template-columns:1fr 1fr}}
@media(max-width:540px){.uinfo{display:none}.formgrid3{grid-template-columns:1fr}}
</style></head>
<body>
<div class="loginwrap" id="login" hidden><form class="logincard" id="loginForm"><div class="brand" style="border:0;padding:0"><div class="brandmark">W</div><div class="brandname" style="color:var(--navy)">Wings<span>Track</span></div></div><h2>Sign in</h2><p>Authorised baggage operations staff only. Your actions are recorded.</p><label for="lid">Username or email</label><input id="lid" autocomplete="username" required><label for="lpw">Password</label><input id="lpw" type="password" autocomplete="current-password" required><button class="btn-primary" type="submit">Sign in</button><div class="formerr" id="loginErr" role="alert"></div></form></div>
<div class="loginwrap" id="pwModal" hidden><form class="logincard" id="pwForm"><h2>Change password</h2><p id="pwNote">Use at least 10 characters with letters and digits.</p><label for="cpw">Current password</label><input id="cpw" type="password" autocomplete="current-password" required><label for="npw">New password</label><input id="npw" type="password" autocomplete="new-password" required><label for="npw2">Repeat new password</label><input id="npw2" type="password" autocomplete="new-password" required><button class="btn-primary" type="submit">Save password</button><button class="btn-light" type="button" id="pwCancel" onclick="$('pwModal').hidden=true">Cancel</button><div class="formerr" id="pwErr" role="alert"></div></form></div>
<div class="app" id="appRoot" hidden>
<aside class="sidebar"><div class="brand"><div class="brandmark">W</div><div class="brandtext"><div class="brandname">Wings<span>Track</span></div><div class="brandtag">BAGGAGE INTELLIGENCE</div></div></div>
<nav class="nav"><div class="navlabel">OPERATIONS</div><a class="active" href="#overview"><span class="ico">▦</span><span class="navtext">Overview</span></a><a href="#tracking"><span class="ico">◉</span><span class="navtext">Bag tracking</span></a><a href="#alerts"><span class="ico">♧</span><span class="navtext">Risk alerts</span></a><a href="#scans"><span class="ico">⌁</span><span class="navtext">Scan activity</span></a><div class="navlabel">MANAGEMENT</div><a href="#register"><span class="ico">＋</span><span class="navtext">Register bag</span></a><a href="#flights"><span class="ico">✈</span><span class="navtext">Flight schedule</span></a><div class="navlabel admin-only" hidden>ADMINISTRATION</div><a class="admin-only" href="#users" hidden><span class="ico">☺</span><span class="navtext">User management</span></a><a class="admin-only" href="#audit" hidden><span class="ico">☰</span><span class="navtext">Audit log</span></a></nav>
<div class="sidebar-bottom"><b>WingsTrack</b><br>Intelligent Baggage Connection & Tracking System<br><br>Prototype · Demo environment</div></aside>
<div class="main"><div class="topbar"><div class="crumb">WingsTrack <span style="color:#B7C1CC"> / </span> <b>Operations overview</b></div><div class="topright"><div class="live"><span class="dot"></span> SYSTEM ONLINE</div><div class="demo">DEMO DATA</div><div class="usermenu"><div class="avatar" id="avatar">OP</div><div class="uinfo"><b id="uname">—</b><span id="urole"></span></div><button class="btn-light btn-small" onclick="openPw()">Password</button><button class="btn-light btn-small" onclick="logout()">Sign out</button></div></div></div>
<main class="content" id="overview">
<div class="pagehead"><div><div class="eyebrow">BAGGAGE CONTROL CENTRE</div><h1>Transfer Operations</h1><div class="subtitle">A clear view of baggage movement, flight connections and handling priorities.</div></div><div class="actions"><button class="btn-light sup-only" hidden onclick="recalculate()">↻ Recalculate risk</button><button class="btn-primary" onclick="refreshAll()">Refresh dashboard&nbsp; ↻</button></div></div>
<div class="kpis"><div class="kpi"><div class="kpi-top">TOTAL TRANSFER BAGS <span class="kpi-icon">▣</span></div><div class="kpi-num" id="total">—</div><div class="kpi-foot">Bags currently in the system</div></div><div class="kpi match-kpi"><div class="kpi-top">MATCHED TO FLIGHT <span class="kpi-icon">✓</span></div><div class="kpi-num" id="matched">—</div><div class="kpi-foot">Successful flight associations</div></div><div class="kpi risk-kpi"><div class="kpi-top">HIGH-RISK BAGS <span class="kpi-icon">!</span></div><div class="kpi-num" id="high">—</div><div class="kpi-foot">Require immediate attention</div></div><div class="kpi alert-kpi"><div class="kpi-top">ACTIVE ALERTS <span class="kpi-icon">⚑</span></div><div class="kpi-num" id="alertsCount">—</div><div class="kpi-foot">Unresolved operational alerts</div></div></div>
<div class="grid-main"><section class="panel" id="tracking"><div class="panel-head"><div><div class="panel-title">Transfer bag tracking</div><div class="panel-sub">Monitor each bag's connection journey and current handling status.</div></div><span class="count" id="bagCount">— records</span></div><div class="panel-body"><div class="filters"><input id="search" placeholder="Search bag tag, passenger or flight…" oninput="loadBags()"><select id="riskFilter" onchange="loadBags()"><option value="">All risk levels</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select><select id="statusFilter" onchange="loadBags()"><option value="">All statuses</option><option>In Transit</option><option>Matched</option><option>Awaiting Scan</option></select></div><div class="tablewrap"><table><thead><tr><th>BAG IDENTIFICATION</th><th>ONWARD FLIGHT</th><th>JOURNEY</th><th>LAST LOCATION</th><th>STATUS</th><th>RISK</th><th>ACTION</th></tr></thead><tbody id="bags"><tr><td colspan="7" class="empty">Loading baggage records…</td></tr></tbody></table></div><div class="statusmsg" id="bagStatus"></div></div></section>
<section class="panel" id="alerts"><div class="panel-head"><div><div class="panel-title">Connection risk alerts</div><div class="panel-sub">Prioritised handling notifications</div></div><span class="count" id="alertCount">Active</span></div><div class="panel-body" id="alertList"><div class="alert-empty">Loading alerts…</div></div></section></div>
<div class="lower-grid"><section class="panel" id="register"><div class="panel-head"><div><div class="panel-title">Register a transfer bag</div><div class="panel-sub">Add a baggage record to the operations list.</div></div><span class="count">NEW RECORD</span></div><div class="panel-body"><form class="formgrid" id="bagForm"><input name="tag" placeholder="Bag tag number *" required><input name="passenger" placeholder="Passenger reference"><input name="origin" placeholder="Origin airport / city"><input name="onward_flight" placeholder="Onward flight number"><input name="connection_deadline" placeholder="Deadline e.g. 2026-12-20T14:30 (UTC)"><input name="last_location" placeholder="Current location" value="Transfer Area"><button class="btn-primary" type="submit">＋&nbsp; Register bag</button></form><div class="statusmsg" id="formStatus"></div></div></section>
<section class="panel" id="scans"><div class="panel-head"><div><div class="panel-title">Recent scan activity</div><div class="panel-sub">Latest recorded baggage handling events.</div></div><span class="count">LATEST EVENTS</span></div><div class="panel-body"><div class="tablewrap"><table><thead><tr><th>BAG TAG</th><th>LOCATION</th><th>SCAN EVENT</th><th>RECORDED AT</th></tr></thead><tbody id="scansBody"><tr><td colspan="4" class="empty">Loading scan events…</td></tr></tbody></table></div></div></section></div>
<section class="panel" id="flights" style="margin-top:16px"><div class="panel-head"><div><div class="panel-title">Onward flight schedule</div><div class="panel-sub">Flights associated with transfer baggage records.</div></div><span class="count">FLIGHT OPERATIONS</span></div><div class="panel-body"><div class="tablewrap"><table><thead><tr><th>FLIGHT</th><th>DESTINATION</th><th>DEPARTURE (UTC)</th><th>FLIGHT STATUS</th></tr></thead><tbody id="flightsBody"><tr><td colspan="4" class="empty">Loading flights…</td></tr></tbody></table></div></div></section>
<section class="panel admin-only" id="users" style="margin-top:16px" hidden><div class="panel-head"><div><div class="panel-title">User management</div><div class="panel-sub">Create staff accounts and control what each role may do. Accounts are disabled, never deleted, so the audit trail stays intact.</div></div><span class="count" id="userCount">— users</span></div><div class="panel-body"><form class="formgrid3" id="userForm"><input name="username" placeholder="Username *" required><input name="email" type="email" placeholder="Email *" required><input name="full_name" placeholder="Full name"><select name="role"><option value="operator">Operator</option><option value="supervisor">Supervisor</option><option value="admin">Admin</option></select><button class="btn-primary" type="submit">＋ Create</button></form><div class="statusmsg" id="userStatus"></div><div class="tablewrap"><table><thead><tr><th>USER</th><th>EMAIL</th><th>ROLE</th><th>STATUS</th><th>LAST SIGN-IN</th><th>ACTIONS</th></tr></thead><tbody id="usersBody"></tbody></table></div></div></section>
<section class="panel admin-only" id="audit" style="margin-top:16px" hidden><div class="panel-head"><div><div class="panel-title">Audit log</div><div class="panel-sub">Who did what, and when. Latest 100 matching entries.</div></div><span class="count">ADMIN ONLY</span></div><div class="panel-body"><div class="filters"><input id="auditQ" placeholder="Filter by user, action or target…" onchange="loadAudit()"></div><div class="tablewrap"><table><thead><tr><th>TIME</th><th>USER</th><th>ACTION</th><th>TARGET</th><th>DETAILS</th><th>IP</th></tr></thead><tbody id="auditBody"></tbody></table></div></div></section>
<div class="footer">WingsTrack · Intelligent Baggage Connection & Tracking System<br>Part of the Wings brand family · Prototype with sample data only · Not connected to live airline or airport systems.</div>
</main></div></div>
<script>
const $=id=>document.getElementById(id);const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let ME=null,CSRF='';const RANK={operator:1,supervisor:2,admin:3};const can=r=>!!ME&&RANK[ME.role]>=RANK[r];
async function api(path,opts={}){const h={"Content-Type":"application/json"};if(CSRF)h["X-CSRF-Token"]=CSRF;const r=await fetch(path,{credentials:'same-origin',...opts,headers:h});if(!r.ok){let e="Request failed";try{e=(await r.json()).detail||e}catch{}if(Array.isArray(e))e=e.map(x=>x.msg).join('; ');if(r.status===401&&ME){ME=null;CSRF='';showLogin('Your session has expired. Please sign in again.')}throw new Error(e)}return r.json()}
function fmt(s){if(!s)return "—";let d=new Date(s);return isNaN(d)?esc(s):d.toLocaleString([], {month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit'})}
async function loadOverview(){let d=await api('/api/overview');$('total').textContent=d.total_bags;$('matched').textContent=d.matched_bags;$('high').textContent=d.high_risk;$('alertsCount').textContent=d.active_alerts}
function progressFor(x){let t=((x.last_location||'')+' '+(x.status||'')).toLowerCase();let n=1;if(t.includes('transfer')||t.includes('sorting')||t.includes('sort'))n=2;if(t.includes('sort'))n=3;if(t.includes('load')||t.includes('loaded')||t.includes('matched'))n=4;return `<div class="progress">${[1,2,3,4].map(i=>`<i class="${i<=n?'done':''}"></i>`).join('')}</div><div class="progress-label">${['Arrived','Transfer','Sorting','Loaded'][n-1]}</div>`}
async function loadBags(){try{let rows=await api('/api/bags?q='+encodeURIComponent($('search').value));let risk=$('riskFilter').value,status=$('statusFilter').value;if(risk)rows=rows.filter(x=>x.risk===risk);if(status)rows=rows.filter(x=>x.status===status);$('bagCount').textContent=rows.length+' records';$('bags').innerHTML=rows.map(x=>`<tr class="${x.risk==='HIGH'?'riskrow':''}"><td><div class="bagid">${esc(x.tag)}</div><div class="passenger">${esc(x.passenger||'Passenger not specified')}</div></td><td><b>${esc(x.onward_flight||'—')}</b></td><td>${progressFor(x)}</td><td>${esc(x.last_location||'—')}</td><td><span class="status">${esc(x.status)}</span></td><td><span class="risk ${esc(x.risk)}">${esc(x.risk)}</span></td><td>${can('supervisor')?`<button class="btn-light btn-small" onclick="prioritiseBag('${esc(x.tag)}')">Prioritise</button>`:'—'}</td></tr>`).join('')||'<tr><td colspan="7" class="empty">No baggage records match these filters.</td></tr>';$('bagStatus').textContent='Showing '+rows.length+' baggage record(s).'}catch(e){$('bagStatus').textContent=e.message}}
async function loadAlerts(){let rows=await api('/api/alerts');$('alertCount').textContent=rows.length+' active';$('alertList').innerHTML=rows.map(x=>`<div class="alert-item"><div class="alerttop"><span class="risk ${esc(x.severity)}">${esc(x.severity)} RISK</span><span class="alertbag">${esc(x.bag_tag)}</span></div><div class="alertmsg">${esc(x.message)}</div><div class="alerttime">${fmt(x.created_at)}</div>${can('supervisor')?`<div class="alert-actions"><button class="textbtn" onclick="prioritiseBag('${esc(x.bag_tag)}')">Prioritise bag →</button><button class="textbtn resolve" onclick="resolveAlert(${x.id})">Resolve alert</button></div>`:''}</div>`).join('')||'<div class="alert-empty">✓ No active connection alerts.<br>All monitored bags are clear.</div>'}
async function loadScans(){let rows=await api('/api/scans');$('scansBody').innerHTML=rows.slice(0,8).map(x=>`<tr><td><b>${esc(x.bag_tag)}</b></td><td>${esc(x.location)}</td><td>${esc(x.event)}</td><td>${fmt(x.scanned_at)}</td></tr>`).join('')||'<tr><td colspan="4" class="empty">No scan events recorded.</td></tr>'}
async function loadFlights(){let rows=await api('/api/flights');$('flightsBody').innerHTML=rows.map(x=>`<tr><td><b>${esc(x.flight_no)}</b></td><td>${esc(x.destination)}</td><td>${fmt(x.departure)}</td><td><span class="flight-status">${esc(x.status)}</span></td></tr>`).join('')||'<tr><td colspan="4" class="empty">No flights available.</td></tr>'}
async function refreshAll(){if(!ME||ME.must_change_password)return;try{const j=[loadOverview(),loadBags(),loadAlerts(),loadScans(),loadFlights()];if(can('admin'))j.push(loadUsers(),loadAudit());await Promise.all(j)}catch(e){console.error(e)}}
async function prioritiseBag(tag){try{await api('/api/bags/'+encodeURIComponent(tag)+'/prioritise',{method:'POST'});await refreshAll()}catch(e){alert(e.message)}}
async function resolveAlert(id){try{await api('/api/alerts/'+id+'/resolve',{method:'POST'});await refreshAll()}catch(e){alert(e.message)}}
async function recalculate(){try{let r=await api('/api/risk/recalculate',{method:'POST'});alert(r.message+'; updated bags: '+r.updated_bags);await refreshAll()}catch(e){alert(e.message)}}
$('bagForm').addEventListener('submit',async e=>{e.preventDefault();let data=Object.fromEntries(new FormData(e.target).entries());try{await api('/api/bags',{method:'POST',body:JSON.stringify(data)});$('formStatus').textContent='Bag registered successfully.';$('formStatus').className='statusmsg good';e.target.reset();await refreshAll()}catch(err){$('formStatus').textContent=err.message;$('formStatus').className='statusmsg bad'}});
function showLogin(msg){$('appRoot').hidden=true;$('pwModal').hidden=true;$('login').hidden=false;$('loginErr').textContent=msg||'';$('lpw').value=''}
function applyRole(){document.querySelectorAll('.admin-only').forEach(e=>e.hidden=!can('admin'));document.querySelectorAll('.sup-only').forEach(e=>e.hidden=!can('supervisor'))}
function startSession(d){ME=d.user;CSRF=d.csrf_token;$('login').hidden=true;if(ME.must_change_password){$('appRoot').hidden=true;openPw();return}$('pwModal').hidden=true;$('appRoot').hidden=false;const nm=ME.full_name||ME.username;$('uname').textContent=nm;$('urole').textContent=ME.role;$('avatar').textContent=nm.split(/\s+/).map(w=>w[0]).join('').slice(0,2).toUpperCase();applyRole();refreshAll()}
function openPw(){$('pwForm').reset();$('pwErr').textContent='';$('pwCancel').hidden=!!ME.must_change_password;$('pwNote').textContent=ME.must_change_password?'You are using a temporary password. Choose a new one to continue (min. 10 characters, letters and digits).':'Use at least 10 characters with letters and digits.';$('pwModal').hidden=false}
async function boot(){try{startSession(await api('/api/auth/me'))}catch(e){showLogin('')}}
async function logout(){try{await api('/api/auth/logout',{method:'POST'})}catch{}ME=null;CSRF='';showLogin('')}
$('loginForm').addEventListener('submit',async e=>{e.preventDefault();$('loginErr').textContent='';try{startSession(await api('/api/auth/login',{method:'POST',body:JSON.stringify({identifier:$('lid').value,password:$('lpw').value})}))}catch(err){$('loginErr').textContent=err.message}});
$('pwForm').addEventListener('submit',async e=>{e.preventDefault();const n=$('npw').value;if(n!==$('npw2').value){$('pwErr').textContent='The new passwords do not match.';return}try{await api('/api/auth/change-password',{method:'POST',body:JSON.stringify({current_password:$('cpw').value,new_password:n})});ME.must_change_password=false;startSession({user:ME,csrf_token:CSRF})}catch(err){$('pwErr').textContent=err.message}});
const ROLES=['operator','supervisor','admin'];
async function loadUsers(){const rows=await api('/api/users');$('userCount').textContent=rows.length+' users';$('usersBody').innerHTML=rows.map(u=>{const self=u.id===ME.id;const role=self?`<span class="status">${esc(u.role)}</span>`:`<select class="mini" onchange="setRole(${u.id},this.value)">${ROLES.map(r=>`<option${r===u.role?' selected':''}>${r}</option>`).join('')}</select>`;const act=self?'You':`<button class="btn-light btn-small" onclick="toggleUser(${u.id},${!u.is_active})">${u.is_active?'Disable':'Enable'}</button> <button class="btn-light btn-small" onclick="resetPw(${u.id},'${esc(u.username)}')">Reset password</button>`;return `<tr><td><div class="bagid">${esc(u.full_name||u.username)}</div><div class="passenger">@${esc(u.username)}</div></td><td>${esc(u.email)}</td><td>${role}</td><td><span class="risk ${u.is_active?'LOW':'HIGH'}">${u.is_active?'ACTIVE':'DISABLED'}</span></td><td>${fmt(u.last_login_at)}</td><td>${act}</td></tr>`}).join('')}
function tempNote(name,pw){$('userStatus').className='statusmsg good';$('userStatus').innerHTML='Temporary password for <b>'+esc(name)+'</b>: <b style="user-select:all">'+esc(pw)+'</b> — shown once. The user must change it at first sign-in.'}
async function setRole(id,role){try{await api('/api/users/'+id,{method:'PATCH',body:JSON.stringify({role})});await Promise.all([loadUsers(),loadAudit()])}catch(e){alert(e.message);loadUsers()}}
async function toggleUser(id,active){if(!confirm(active?'Enable this account?':'Disable this account and sign the user out?'))return;try{await api('/api/users/'+id,{method:'PATCH',body:JSON.stringify({is_active:active})});await Promise.all([loadUsers(),loadAudit()])}catch(e){alert(e.message)}}
async function resetPw(id,name){if(!confirm('Reset the password for '+name+'?'))return;try{const r=await api('/api/users/'+id+'/reset-password',{method:'POST'});tempNote(name,r.temporary_password);loadAudit()}catch(e){alert(e.message)}}
$('userForm').addEventListener('submit',async e=>{e.preventDefault();const d=Object.fromEntries(new FormData(e.target).entries());try{const r=await api('/api/users',{method:'POST',body:JSON.stringify(d)});e.target.reset();tempNote(r.user.username,r.temporary_password);await Promise.all([loadUsers(),loadAudit()])}catch(err){$('userStatus').className='statusmsg bad';$('userStatus').textContent=err.message}});
function shortDetails(d){try{const s=JSON.stringify(d||{});return s==='{}'?'—':s.length>90?s.slice(0,90)+'…':s}catch{return '—'}}
async function loadAudit(){const rows=await api('/api/audit?limit=100&q='+encodeURIComponent($('auditQ').value));$('auditBody').innerHTML=rows.map(a=>`<tr><td>${fmt(a.at)}</td><td><b>${esc(a.username||'—')}</b></td><td>${esc(a.action)}</td><td>${esc(a.entity)} ${esc(a.entity_id)}</td><td>${esc(shortDetails(a.details))}</td><td>${esc(a.ip)}</td></tr>`).join('')||'<tr><td colspan="6" class="empty">No audit entries.</td></tr>'}
boot();setInterval(()=>{if(ME)refreshAll()},60000);
</script></body></html>"""

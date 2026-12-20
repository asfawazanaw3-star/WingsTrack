# WingsTrack — Phase 2

**Intelligent Baggage Connection & Tracking System** (FastAPI + PostgreSQL)

## What's new in Phase 2
- **PostgreSQL** storage for bags, flights, scans, alerts, users, sessions and audit logs.
- **Secure login** with username or email + password (Argon2 hashing, server-side sessions, HttpOnly + SameSite=Strict cookie, CSRF token, account lockout after repeated failures).
- **Roles**: Admin, Supervisor, Operator.
- **User management** (Admin): create staff, change role, disable/enable, reset password (temporary password shown once; the user must change it at first sign-in).
- **Audit log** (Admin): logins, failed logins, bag/scan/alert actions, user changes, password changes.

## Roles
| Action | Operator | Supervisor | Admin |
|---|:--:|:--:|:--:|
| View dashboard, bags, scans, flights, alerts | ✓ | ✓ | ✓ |
| Register bag, record scan | ✓ | ✓ | ✓ |
| Prioritise bag, resolve alert, recalculate risk | – | ✓ | ✓ |
| Manage users, view audit log | – | – | ✓ |

## Deploy on Render
1. **Create a PostgreSQL database** on Render (New → PostgreSQL). Copy its **Internal Database URL**.
2. Open your Web Service → **Environment** and add:

| Variable | Value |
|---|---|
| `DATABASE_URL` | the Internal Database URL |
| `ADMIN_USERNAME` | e.g. `admin` |
| `ADMIN_EMAIL` | your email |
| `ADMIN_PASSWORD` | a strong password (10+ chars, letters and digits) |

3. Build Command: `pip install -r requirements.txt`
4. Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Health Check Path: `/health`
6. Deploy. On first start the tables are created and the first admin is made from the `ADMIN_*` values. You must change that password at first sign-in. After that you may delete `ADMIN_PASSWORD` from the environment.

### Optional settings
`SEED_DEMO` (default `true`; set `false` for real data) · `SESSION_HOURS` (8) · `MAX_FAILED_LOGINS` (5) · `LOCK_MINUTES` (15) · `COOKIE_SECURE` (`true`; use `false` only for local http testing) · `ENABLE_DOCS` (`false`; `true` shows `/docs`).

## Run locally
```bash
pip install -r requirements.txt
export DATABASE_URL=postgresql://user:pass@localhost:5432/wingstrack
export ADMIN_PASSWORD='ChangeMe12345' COOKIE_SECURE=false
uvicorn main:app --reload
```

## Notes and limits
- Data from Phase 1 (SQLite) is not migrated; Phase 2 starts with a fresh PostgreSQL database.
- Users are disabled, not deleted, so the audit trail stays complete.
- Still a prototype: no live airline/airport/SITA feeds; the risk rule is a simple demonstration rule.
- Before real operations: HTTPS only, rate limiting at the proxy, backups of the database, and a security review.

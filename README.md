# WingsTrack
**Intelligent Baggage Connection & Tracking System**

WingsTrack is a unified FastAPI baggage-connection operations prototype with a light operations dashboard, role-based access, baggage workflow, flight schedule management, audit history, and PostgreSQL persistence.

## Repository layout
Keep these three files together in the single GitHub repository root:
- `main.py`
- `requirements.txt`
- `README.md`

No frontend/backend subfolders and no `render.yaml` are required.

## Included capabilities
- Light Operations dashboard and existing baggage monitoring workflow.
- Admin, Supervisor, Operator role checks.
- PBKDF2-HMAC-SHA256 password hashing.
- Signed 12-hour bearer tokens with server-side session records, logout, logout-all, and revocation.
- Login throttling (in-process; see production hardening below).
- Password change and administrator password reset; password reset revokes existing sessions.
- Actor-aware baggage history and write-operation audit logs.
- Flight create, update, list, and guarded delete APIs.
- Risk calculation using the earlier of the bag connection deadline and onward-flight departure.
- PostgreSQL connection pooling when `DATABASE_URL` is configured.
- Additive schema migration tracking and indexes for upgrades from earlier schemas.
- QR generation as SVG.
- Offline scan synchronization endpoint with event IDs for retry-safe deduplication.
- CORS allowlist and standard security response headers.
- `/health` database readiness check.

## Render deployment
Use one Render Python Web Service and one managed PostgreSQL database. Put all application files in the repository root.

**Build command**
```bash
pip install -r requirements.txt
```

**Start command**
```bash
uvicorn main:app --host 0.0.0.0 --port $PORT
```

**Health check path**
```text
/health
```

**Environment variables**
| Key | Value |
|---|---|
| `DATABASE_URL` | Render PostgreSQL Internal Database URL |
| `SECRET_KEY` | Random secret of at least 32 characters |
| `ADMIN_USERNAME` | Initial administrator username (first setup only) |
| `ADMIN_PASSWORD` | Initial administrator password, at least 12 characters |
| `CORS_ALLOWED_ORIGINS` | Comma-separated exact trusted origins; leave unset if dashboard and API share this origin |
| `DB_POOL_MAX_SIZE` | Optional; defaults to 10 |
| `TOKEN_TTL_SECONDS` | Optional; defaults to 43200 (12 hours) |

Do not commit `.env`, database URLs, passwords, API keys, or other secrets. Use Render's generated secret facility for `SECRET_KEY`. Use the database's **Internal Database URL** when the web service and database are in the same Render region.

The first active Admin is bootstrapped from `ADMIN_USERNAME` and `ADMIN_PASSWORD`. Once an active Admin exists in the database, these two variables are no longer required for subsequent starts. Changing `ADMIN_PASSWORD` does not reset an existing user's password; use the Admin reset endpoint instead.

## API reference

### Authentication
- `POST /api/auth/login`
- `GET /api/auth/me`
- `POST /api/auth/logout`
- `POST /api/auth/logout-all`
- `POST /api/auth/change-password`
- `POST /api/auth/admin-reset/{user_id}` (Admin only)

### Users and audit
- `GET /api/users` (Admin)
- `POST /api/users` (Admin)
- `PATCH /api/users/{user_id}/active` (Admin)
- `GET /api/audit` (Admin)

### Flights
- `GET /api/flights` (all authenticated roles)
- `POST /api/flights` (Admin/Supervisor)
- `PATCH /api/flights/{flight_id}` (Admin/Supervisor)
- `DELETE /api/flights/{flight_id}` (Admin/Supervisor; blocked while bags are assigned)

Flight departure values must be ISO-8601 timestamps with a timezone, for example `2026-12-24T18:30:00+03:00`.

### Baggage operations
- `GET /api/overview`
- `GET /api/bags`
- `POST /api/bags`
- `POST /api/bags/{bag_tag}/assign-flight`
- `POST /api/bags/{bag_tag}/transfer-confirm`
- `POST /api/bags/{bag_tag}/loading-verify`
- `GET /api/bags/{bag_tag}/history`
- `GET /api/bags/{bag_tag}/qr`
- `POST /api/scans`
- `GET /api/scans`
- `GET /api/alerts`
- `POST /api/alerts/{alert_id}/resolve`
- `POST /api/bags/{bag_tag}/prioritise`
- `POST /api/risk/recalculate`

### Offline scan upload
`POST /api/sync/scans` accepts an authenticated JSON array (maximum 100 events per request). Each event requires a stable, unique `event_id`, `bag_tag`, `location`, `event`, and ISO-8601 `scanned_at`. Repeated `event_id` values are ignored, making retries safe.

Example:
```json
[
  {
    "event_id": "device-01-000045",
    "bag_tag": "ET123456789",
    "location": "Transfer Belt 2",
    "event": "Bag scanned offline",
    "scanned_at": "2026-12-24T14:20:00+03:00"
  }
]
```

This API is the server-side synchronization receiver. A complete offline-first mobile experience still requires a client-side PWA/service worker and IndexedDB queue in the browser; this backend release does not claim that browser-side offline queue has been implemented.

## Roles
- **Admin:** user administration, audit access, all operations.
- **Supervisor:** flight management, risk recalculation, prioritisation, and operational workflows.
- **Operator:** baggage scans, registration, assignment, transfer and loading workflow.

## Important production boundary
This is an enhanced prototype / pre-production foundation, **not a certified live airline baggage system**. It is not connected to Ethiopian Airlines, SITA WorldTracer, a DCS, BRS, passenger manifests, airport scanner networks, or live flight feeds. No airline or airport integration is implied.

Before live airport use, the operator and airline must provide authorized API specifications, credentials, commercial/legal agreements, security approval, data-protection review, operational procedures, failover design, backup/restore testing, monitoring, and acceptance testing. SITA/DCS integration must be implemented against the actual authorized interface; it cannot be safely fabricated without those specifications.

## Remaining production hardening
- Login throttling currently uses process memory. For multi-instance or multi-worker production, move it to a shared Redis or database-backed limiter.
- CORS should be configured with the exact trusted web origins only.
- Add a real client-side PWA/service worker + IndexedDB offline queue and conflict-resolution UX.
- Add formal Alembic migration scripts and a tested rollback strategy before frequent schema releases.
- Configure managed database backups, restore drills, monitoring, alerting, TLS, secrets rotation, and incident response.
- Add automated integration tests against the actual Render PostgreSQL service.
- Complete independent penetration testing and airline operational acceptance before production.

## Render checklist
1. Confirm all three files are in the GitHub repository root.
2. Confirm `DATABASE_URL`, `SECRET_KEY`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD` are set in the Render Web Service environment.
3. Ensure `SECRET_KEY` is 32+ characters and initial `ADMIN_PASSWORD` is 12+ characters.
4. Set the build/start/health-check commands above.
5. Deploy and verify `/health` returns `status: ok` and `database: connected`.
6. Sign in, create a non-admin test account, and validate role restrictions and baggage workflows.


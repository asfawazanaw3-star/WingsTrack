# WingsTrack — Integrated Phase 1 + Phase 2 + Phase 3

**Intelligent Baggage Connection & Tracking System**

WingsTrack is a single-application baggage connection monitoring and handling prototype. The dashboard, user security, administration, and baggage workflow run together in one FastAPI service. All three application files are kept in the repository root.

## Main capabilities

- Live-style operations dashboard with baggage search, status and risk filters, connection alerts, flight schedule, scan activity, and key metrics.
- Risk recalculation, baggage prioritisation, and alert resolution.
- Secure login using PBKDF2-HMAC-SHA256 password hashing and signed 12-hour bearer tokens.
- Admin, Supervisor, and Operator roles with role-based permissions.
- Admin user management and audit log.
- Baggage registration and QR-code generation.
- Camera-based QR/barcode scanning when supported by the browser and HTTPS camera permissions; manual tag entry is also available.
- Onward-flight assignment, transfer confirmation, aircraft-loading verification, and timestamped baggage history.
- PostgreSQL persistence through `DATABASE_URL`. If `DATABASE_URL` is absent, the app falls back to a local SQLite file; that fallback is for local development only and is not durable on Render restarts or redeploys.

## Repository structure

Keep these files together in the repository root:

- `main.py`
- `requirements.txt`
- `README.md`

## Deploy on Render

Create one Python Web Service connected to the GitHub repository and one managed PostgreSQL database. Use the PostgreSQL **Internal Database URL** in the Web Service when both services are in the same Render region.

### Environment variables

Set these on the Web Service (do not put secrets in GitHub):

- `DATABASE_URL` — Render PostgreSQL Internal Database URL.
- `SECRET_KEY` — randomly generated secret with at least 32 characters.
- `ADMIN_USERNAME` — username for the initial administrator.
- `ADMIN_PASSWORD` — initial administrator password with at least 12 characters.

The initial Admin account is created only if that username does not already exist. The application refuses to start if there is no active Admin account, or if `SECRET_KEY` is shorter than 32 characters. `ADMIN_PASSWORD` must contain at least 12 characters when bootstrapping the first Admin. Changing `ADMIN_PASSWORD` later does not change an existing account's password.

### Render settings

- Runtime: Python 3
- Root Directory: leave blank
- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Health Check Path: `/health`

Deploy the latest commit after confirming the files and environment variables. Keep `.env` files and credentials out of the repository.

## Main API routes

- `GET /health` — service health check.
- `POST /api/auth/login` — login and bearer-token issue.
- `GET /api/overview` — dashboard metrics.
- `GET /api/bags` and `POST /api/bags` — list and register baggage.
- `POST /api/bags/{bag_tag}/assign-flight` — assign an onward flight.
- `POST /api/bags/{bag_tag}/transfer-confirm` — confirm transfer handling.
- `POST /api/bags/{bag_tag}/loading-verify` — verify aircraft loading.
- `GET /api/bags/{bag_tag}/history` — baggage event history.
- `GET /api/bags/{bag_tag}/qr` — QR code as SVG.
- `GET /api/users`, `POST /api/users`, `PATCH /api/users/{user_id}/active` — administrator user management.
- `GET /api/audit` — administrator audit log.

All `/api/*` routes other than login require a bearer token. The HTML dashboard shell and `/health` are public; dashboard data requires login.

## Prototype scope and limitations

The application contains demonstration flight and baggage records. It is not connected to Ethiopian Airlines, SITA, airport scanners, passenger manifests, live flight feeds, baggage reconciliation systems, or interline baggage networks. Real integrations require authorized APIs, credentials, agreements, and operational testing. Before production use, complete a security review and establish database backups, monitoring, password reset and rotation, rate limiting, and operational access-control procedures.


## Verification notes

The integrated source was checked for Python syntax, JavaScript syntax, ZIP integrity, application startup with a local SQLite test database, login and role permissions, baggage registration, duplicate-tag handling, flight assignment, transfer confirmation, loading verification, history, QR generation, scans, and audit logging. These checks passed. A live connection to the Render PostgreSQL database was not available during this review, so PostgreSQL connectivity must still be confirmed on Render.

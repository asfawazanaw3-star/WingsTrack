# WingsTrack — Integrated Phase 1 + Phase 2 + Phase 3

**Intelligent Baggage Connection & Tracking System**

This release combines the Light Operations dashboard, secure user access and administration, and the first baggage-handling workflow in one FastAPI application. All application files stay in the repository root and are deployed as one Render Web Service. No `backend/` or `frontend/` folders and no `render.yaml` are required.

## Included features

### Phase 1 — Light Operations
- Responsive light-theme operations dashboard.
- Baggage list, search, risk and status filters.
- Connection risk alerts, prioritisation and recalculation.
- Flight schedule, scan activity and overview KPIs.

### Phase 2 — Security and administration
- PBKDF2-HMAC-SHA256 password hashing.
- Signed, 12-hour bearer tokens; active account is checked on each API request.
- Admin, Supervisor and Operator roles.
- Admin user creation, role selection, account enable/disable and user listing.
- Admin audit-log page and API for successful write operations.
- PostgreSQL persistence when `DATABASE_URL` is set; SQLite is used only for isolated local development/tests.

### Phase 3 — Baggage operations
- Bag registration and QR-code generation.
- Camera-based QR/barcode scanning where the browser supports `BarcodeDetector` and camera access over HTTPS; manual tag entry remains available.
- Onward-flight assignment.
- Transfer confirmation and loading verification.
- Timestamped bag history timeline, including scan events and operational milestones.
- The workflow is embedded in the existing dashboard; selecting a navigation task highlights its section without opening a separate application page or stopping dashboard refresh.

## Roles
- **Admin:** all operations, user management and audit logs.
- **Supervisor:** operational actions, risk recalculation, alert resolution and bag prioritisation; no user administration or audit-log access.
- **Operator:** routine bag registration, scanning, flight assignment, transfer confirmation, loading verification and read-only operational views.

## Render deployment — one Web Service

1. Create or use one managed PostgreSQL database in Render.
2. Keep the existing GitHub repository and put `main.py`, `requirements.txt`, and `README.md` in its root.
3. In the existing Render Web Service, set **Auto-Deploy to No** while preparing the release. Do not deploy until the database and environment are configured and you are ready to replace the current service version.
4. Add these environment variables to the Web Service:
   - `DATABASE_URL`: the Render PostgreSQL **Internal Database URL**.
   - `SECRET_KEY`: a randomly generated secret of at least 32 characters.
   - `ADMIN_USERNAME`: initial administrator username.
   - `ADMIN_PASSWORD`: initial administrator password, at least 12 characters.
5. Use these settings:
   - Runtime: Python 3
   - Root Directory: leave blank
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - Health Check Path: `/health`
6. Deploy manually when ready. Keep secrets out of GitHub; never commit `.env` files.

The first Admin account is created only when the configured username does not already exist. Changing `ADMIN_PASSWORD` later does not reset an existing account password. Store the initial credentials securely.

## API additions

- `POST /api/bags/{bag_tag}/assign-flight` — JSON: `{"flight_no":"ET302"}`
- `POST /api/bags/{bag_tag}/transfer-confirm` — JSON: `{"location":"Transfer Area","note":"Transfer confirmed"}`
- `POST /api/bags/{bag_tag}/loading-verify` — JSON: `{"location":"Aircraft Loading","note":"Loading verified"}`
- `GET /api/bags/{bag_tag}/history` — returns bag details and ordered event timeline.
- `GET /api/bags/{bag_tag}/qr` — returns an SVG QR code containing the bag tag.

All `/api/*` routes except login require a bearer token. `/health` and the HTML shell are public; the dashboard itself requires login.

## Verification and limitations

The isolated test suite covers Python compilation, JavaScript syntax, health and dashboard responses, authentication, invalid credentials, role permissions, Admin user management, audit logs, bag registration, duplicate handling, QR generation, flight assignment, transfer confirmation, loading verification, and bag history. These tests were run with an isolated SQLite database. A live PostgreSQL server was not available in this test environment, so PostgreSQL connectivity and migration behavior still need to be confirmed against the Render database before production deployment.

This is a prototype with seeded demonstration flights and baggage records. It is **not connected** to Ethiopian Airlines, airport scanners, passenger manifests, live flight feeds, baggage reconciliation systems or interline baggage networks. Those integrations require authorized airline/airport APIs, credentials, agreements and operational testing. Production use also requires security review, backups, monitoring, password reset/rotation, rate limiting and formal access-control procedures.

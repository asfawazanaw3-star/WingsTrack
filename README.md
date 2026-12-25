# WingsTrack — Balanced Dashboard Layout Release

## v3.14.0 — Balanced dashboard layout and collapsed History

- Rebuilt the lower dashboard layout so Register a Bag and Onward Flight Schedule sit side by side on desktop.
- History is now a collapsed-by-default expandable panel; it opens only when selected.
- Bag Operations spans the full dashboard width below those panels.
- On narrow/mobile screens, panels stack into one column.
- Preserved history search, filters, refresh, bag workflow, and existing data/API behavior.
- UI-only change; no database schema or stored records are modified.



- Reduced desktop vertical spacing, panel padding, headings, KPI cards, action buttons and table density so the main operational workspace uses the available screen more efficiently.
- Corrected the mobile navigation CSS so the labelled slide-out drawer, backdrop and close behaviour use one consistent state.
- Replaced the long History table with compact, collapsed activity rows. Selecting a row expands its description, location/method, user and UTC time. Search and activity-type filtering remain available.
- Preserved the unified History API and role-based access; this is a presentation-only change with no database schema or stored-record changes.
- Kept the eight main quick actions and the bag-specific journey timeline.

## v3.12.0 — Simplified interface and unified History

- Consolidated scan activity and administrator audit activity into one **History** page with a search box and activity-type filter.
- Removed separate Scan history and Activity log navigation entries to reduce menu length and duplicated screens.
- Kept the per-bag timeline inside Bag handling, where staff can see the full event sequence for the selected bag.
- Added a role-aware `/api/history` read endpoint: Operators see only baggage activity for bags assigned to them; Supervisors see operational baggage activity; Admins additionally see system audit activity.
- Retained existing scan, baggage, account, flight, alert, and audit records. No database schema migration or deletion of existing data is introduced.
- This release focuses on reducing visual complexity and navigation length; it does not add external airline or airport integrations.


**Intelligent Baggage Connection & Tracking System**

WingsTrack is a single-application baggage connection monitoring and handling prototype. It uses one FastAPI service and keeps all application files in the repository root.


## v3.10.0 — Clearer main actions

- Expanded the dashboard's main action area to eight direct actions: Scan a bag, Find a bag, Flight information, Risk alerts, Register a bag, Bag journey, Assign / transfer / load, and Recent scans.
- Each action jumps to its existing workflow section; this release does not introduce new backend endpoints or claim new airline-system integrations.
- Reflowed the action area into four columns on wider screens and two columns on mobile for easier tapping and reading.
- Added visible keyboard-focus styling to the quick-action buttons.
- Existing API routes, authentication, roles, database tables, and stored operational records are unchanged by this UI-only patch.

## Role-based workspaces

- **Admin:** full system and operational overview, user management, account activation, and audit log.
- **Supervisor:** operational monitoring, baggage tracking, connection-risk review, prioritisation, alert resolution, flight visibility, and baggage workflow oversight.
- **Operator:** frontline baggage registration, scanning, flight association, transfer confirmation, loading verification, and bag history. Operators cannot prioritise bags, resolve alerts, recalculate risk, manage users, or access audit logs.
- Shared operational information remains visible to roles that need it for coordinated handling.

The role-specific workspace is selected automatically after each user's username/password login. The existing light UI design is retained.

## Sign-in, sign-out and simultaneous users

- Opening the application without an active tab session shows the username/password sign-in screen.
- The signed-in username and role appear in the top bar, with a visible **Sign out** button.
- Sign out revokes that login session, clears the browser-tab token and returns to the sign-in screen.
- Tokens are stored in `sessionStorage` (per browser tab), not shared `localStorage`. Separate tabs can sign in as different staff members; separate devices and browsers can also be used at the same time.
- Each successful login creates its own server-side session record. Signing out one user does not sign out other users' sessions.

## Account recovery and email verification

- Each user account has one unique recovery email address. Admin enters an email when creating a user and can update a user's email from **User Management**.
- Every user, including Admin, can set or update their own recovery email from the **Account recovery email** panel after signing in.
- A verification link is sent to the address. The address becomes eligible for recovery only after the user opens the link. Verification links expire after 30 minutes and are single-use.
- **Forgot username?** sends the username to the verified email address.
- **Forgot password?** sends a one-time reset link to the verified email address. The link expires after 15 minutes and can be used once only.
- Reset tokens are stored as SHA-256 hashes, not as usable plaintext tokens. Recovery requests use generic responses so the login screen does not reveal whether an email belongs to an account. Requests are rate-limited.
- A successful password reset revokes every active session for that account. The user must sign in again with the new password.
- Admins cannot view any user's password. Admins can update recovery email addresses, but the email owner must verify the address before recovery is enabled.
- Existing accounts are retained. Their email starts as **Not set** / **Not verified** until the user adds it or Admin updates it.

### Required email service configuration

Email recovery requires an SMTP service. Add these as **Render Web Service Environment Variables**; never commit them to GitHub:

- `APP_BASE_URL` — public app URL, e.g. `https://wingstrack.onrender.com`.
- `SMTP_HOST` — SMTP server hostname.
- `SMTP_PORT` — usually `587` for STARTTLS or `465` for implicit TLS.
- `SMTP_USERNAME` — SMTP username, if required by the provider.
- `SMTP_PASSWORD` — SMTP password or provider-issued app password, if required.
- `SMTP_FROM_EMAIL` — verified sender email address.
- `SMTP_USE_TLS` — `true` for STARTTLS (default).
- `SMTP_USE_SSL` — `true` only for implicit TLS services such as port 465; otherwise `false`.

For Gmail SMTP, use a Google App Password with 2-Step Verification enabled; do not use your normal Google account password. Follow your email provider's current SMTP instructions. Do not share SMTP credentials in chat or place them in source files.

If SMTP is not configured or the provider rejects the message, email verification and recovery messages cannot be delivered. The app will not mark an email as verified until the one-time verification link is opened.

## Security and access control

Role restrictions are enforced by the API as well as the interface. User management and audit endpoints are Admin-only. Risk recalculation, prioritisation and alert resolution are restricted to Admin and Supervisor. Passwords are hashed using PBKDF2-HMAC-SHA256. Recovery tokens are random, hashed at rest, short-lived and single-use. Password reset revokes all active sessions for the affected user.

## Individual Operator task assignment

- Admin and Supervisor can assign a bag to an active Operator username from the **Task assignments** workspace.
- Operators see only bags assigned to their own username in the baggage list, overview counts, scan activity and alerts.
- An Operator who registers a new bag automatically becomes its assigned Operator.
- The API checks ownership before an Operator can view bag history/QR or perform scan, flight-assignment, transfer and loading actions on a bag.
- Existing baggage records are retained during deployment. They initially show as **Unassigned** and must be assigned by Admin or Supervisor before Operators can see them.


## Intelligent Connection Decision Engine and MCT Rules (v3.4.0)

The baggage record supports an inbound arrival timestamp (UTC), transfer airport code, airline, connection type and a fallback MCT value. Admin and Supervisor users can manage MCT rules in the **MCT rules** workspace by airport, airline and connection type. The risk recalculation compares the inbound arrival and onward departure times, calculates the planned connection buffer after MCT, and considers the time remaining until departure and the bag's handling status.

- **HIGH:** connection is below MCT, departure has passed while the bag is not loaded, or the remaining handling window is critically short.
- **MEDIUM:** connection buffer is narrow, the departure window is short, or required flight information is missing.
- **LOW:** connection buffer is sufficient and the departure is not imminent, or loading is verified.
- Each assessment stores an explanation, connection buffer (minutes), and recommended next action. These appear in the baggage tracking table and risk alerts.
- If inbound arrival time is not supplied, the engine explicitly marks the result as **provisional** and uses only a time-to-departure fallback. It does not pretend to have calculated MCT feasibility.
- A rule may use a specific airline name or `*` for all airlines at that airport. An exact airline rule takes priority over the airport-wide wildcard rule.
- When a matching active rule exists, its MCT is applied automatically at bag registration. When an MCT rule changes, Admin/Supervisor can recalculate risk to apply the latest rule to existing bags.
- Disabling a rule allows a matching wildcard rule to take over; if no active rule remains, the bag returns to its saved fallback MCT.
- Existing baggage records are preserved by additive database migrations. Their new fields receive safe defaults; existing records without inbound arrival data are assessed provisionally.
- MCT rule changes are audit-logged through the existing API audit middleware. Operators can read operational data but cannot create, edit or disable MCT rules.

The engine is a decision-support prototype, not an airline-certified MCT rules service. Real operations must use the correct airport, terminal, airline, interline and security-transfer MCT rules, verified by the relevant airport/airline authority. Current rules cover airport + airline + broad connection type; terminal-specific and carrier/interline exception matrices, authoritative rule imports and live flight-data integration remain future work.

## Repository structure

Keep these three files together in the repository root:

- `main.py`
- `requirements.txt`
- `README.md`

## Deploy on Render

- Runtime: Python 3
- Root Directory: leave blank
- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Health Check Path: `/health`

Keep the existing Render PostgreSQL database and existing environment variables. Add the SMTP and `APP_BASE_URL` variables above. Do not delete or recreate the existing database. The additive database migrations add account-recovery, connection-decision and MCT-rule fields/tables without deleting existing user, flight or baggage records. New baggage fields include inbound arrival time, airport, airline, connection type, selected/fallback MCT, connection buffer, explanation and recommended action.

Required existing environment variables:

- `DATABASE_URL`
- `SECRET_KEY` (at least 32 characters)
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD` (at least 12 characters for initial Admin bootstrap)

## Main authentication and account API routes

- `POST /api/auth/login` — login and bearer-token issue.
- `POST /api/auth/logout` — revoke the current session.
- `POST /api/auth/email` — set/update the signed-in user's recovery email and send a verification link.
- `POST /api/auth/forgot-username` — send the username to a verified email.
- `POST /api/auth/forgot-password` — send a one-time password reset link.
- `POST /api/auth/reset-password` — consume the reset token, update the password and revoke all sessions for that user.
- `GET /api/auth/verify-email` — verify an email address.
- `GET /api/users`, `POST /api/users` — Admin user management; email is required when creating a new account.
- `PATCH /api/users/{user_id}/email` — Admin-only recovery email update, followed by email verification.
- `GET /api/audit` — administrator audit log.
- `GET /api/mct-rules` — list airport/airline/connection-type MCT rules (authenticated roles).
- `POST /api/mct-rules` — create an MCT rule (Admin/Supervisor).
- `PATCH /api/mct-rules/{rule_id}` — change MCT minutes or enable/disable a rule (Admin/Supervisor).
- `POST /api/risk/recalculate` — Admin/Supervisor MCT-based connection assessment, with an explicitly provisional fallback when inbound arrival time is missing.

## Prototype scope and limitations

The application is a demonstration prototype. It is not connected to Ethiopian Airlines, SITA, airport scanners, passenger manifests, live flight feeds, baggage reconciliation systems, or interline baggage networks. No full browser offline queue/PWA is included. Before operational deployment, complete an independent security review, database backups, monitoring, distributed rate limiting, MFA for privileged accounts, authorised integrations, and airport operational testing.

## Verification

Local automated checks performed for this release:

- Python compilation and JavaScript syntax check.
- Independent Admin, Supervisor and Operator sessions; signing out one user leaves other sessions active.
- Email assignment and verification for Admin and Operator accounts using a mocked email sender.
- Forgot-username email delivery to a verified address.
- Password reset, single-use token enforcement, password change, and revocation of existing sessions.
- Legacy SQLite schema migration while retaining existing user and baggage records.
- Intelligent decision engine unit checks for feasible connections, below-MCT connections, imminent departures, missing inbound timestamps, and verified loading.
- Authenticated API integration check for bag registration, risk recalculation and persisted explanation/action fields.
- Additive SQLite migration check for all new connection-decision fields.

These checks were run locally against SQLite with email delivery mocked. A live connection to the Render PostgreSQL database and a real SMTP provider was not available during this review. The new migration and decision API therefore still require verification on a staging PostgreSQL deployment before production use. Verify SMTP delivery and PostgreSQL migration on Render after deployment.


## Operational priority overview (v3.5.0)

The dashboard now includes a priority overview built from the baggage records visible to the signed-in user. It shows risk distribution and unassigned workload, and lists up to five active bags ordered by risk (HIGH, MEDIUM, LOW) and then by the smallest recorded connection slack. The Open action moves the operator to the existing bag workflow and loads its event history. Airport and onward-flight filters are available in baggage tracking and are applied alongside the existing search, risk, and status filters. Operator visibility continues to be restricted by the existing server-side assignment filter.

The priority queue is an operational sorting aid, not an automated dispatch decision or a validated prediction. It depends on the quality and freshness of recorded bag, flight, arrival, and MCT data.

## Verification notes

The release should be checked with Python compilation, JavaScript syntax validation, ZIP integrity, API startup and authenticated bag-list tests. The dashboard priority ordering and filter logic should be tested with representative HIGH / MEDIUM / LOW bags, missing slack values, airport/flight filters, and Operator-scoped data. A local SQLite test does not prove Render PostgreSQL compatibility; verify that separately after deployment.


## Operational priority overview (v3.5.0)

The dashboard includes a priority overview built from the baggage records visible to the signed-in user. It shows risk distribution and unassigned workload, and lists up to five active bags ordered by risk (HIGH, MEDIUM, LOW) and then by the smallest recorded connection slack. The Open action moves the operator to the existing bag workflow and loads its event history. Airport and onward-flight filters are available in baggage tracking and are applied alongside the existing search, risk, and status filters. Operator visibility continues to be restricted by the existing server-side assignment filter.

The priority queue is an operational sorting aid, not an automated dispatch decision or a validated prediction. It depends on the quality and freshness of recorded bag, flight, arrival, and MCT data.

## Verification notes

The release was checked for Python syntax, JavaScript syntax, ZIP integrity, application startup with a local SQLite test database, login, authenticated baggage listing, and priority-queue sorting/count logic. A live connection to the Render PostgreSQL database was not available during this review, so PostgreSQL connectivity must still be confirmed on Render.

## Smart scanning and bag journey timeline (v3.6.0)

- The bag workflow camera scanner can read QR, Code 128 and EAN-13 barcodes on browsers that expose `BarcodeDetector` and grant camera access over HTTPS.
- A successful camera read now records a scan event using the selected scan location and event type. Manual scan recording is also available.
- If the network is unavailable, scan events are queued in that browser's `localStorage` and submitted when connectivity returns while the app is open. The queue is device- and browser-specific; clearing site data or using another device will not carry queued scans across. This is not a full offline PWA or a guaranteed background sync service.
- The bag timeline shows the latest recorded handling event first and includes the bag's current status and last known location.
- Repeated camera reads of the same tag are briefly suppressed to reduce accidental duplicate scans. Server-side scan events remain authoritative; queued events are not confirmed until synchronization succeeds.

Camera support depends on the device/browser. If native barcode detection is unavailable, operators can enter the tag manually or use a separate scanner keyboard. Offline queue behavior should be verified on the target mobile devices before any operational deployment.

## Verification notes for v3.6.0

Python compilation and embedded JavaScript syntax checks passed. API scan recording and history endpoints are unchanged. This release has not been tested against the live Render PostgreSQL database or real airport scanners.


## v3.7.0 — Duplicate scan protection

- Every newly captured online or offline scan receives a stable event ID in the browser before submission.
- The same event ID can be retried safely: the API returns the existing scan instead of creating another scan/history event.
- A database unique index provides the final protection when two operators or retry requests submit the same event concurrently.
- Reusing an event ID for a different bag is rejected with HTTP 409.
- The `event_id` column is added through an additive migration; existing scan records and baggage history are preserved.
- Older queued scans without an event ID receive a deterministic fallback ID during synchronization.

### Verification notes

Local verification covers Python compilation, embedded JavaScript syntax, SQLite migration, login, bag registration, first scan, duplicate retry, and cross-bag event-ID conflict. PostgreSQL-specific execution and live Render deployment still require a separate staging verification; this release does not claim that those checks have been completed.


## v3.8.0 — Database readiness and operational reliability

- The public `GET /health` endpoint now runs a lightweight `SELECT 1` against the configured database. It returns HTTP 200 only when the database is reachable, and HTTP 503 when it is not.
- The response identifies only the database engine (`postgresql` or `sqlite`) and connection state. It never returns the database URL, credentials, hostname, or raw driver exception.
- Render should use the PostgreSQL `DATABASE_URL`; the SQLite fallback is intended only for local development and is not durable across service restarts or redeploys.
- Before production updates, take a database backup using the database provider's supported backup/restore controls. Verify restore procedures against a separate test database; never experiment on the live WingsTrack database. Keep the backup outside the application repository and do not commit credentials or backup files to GitHub.

### Verification boundary

The health endpoint is verified locally with SQLite and simulated database failure. A real Render PostgreSQL connectivity, migration, backup, and restore test still requires a separate PostgreSQL test database and has not been claimed as completed.

## Version 3.9.0 — simpler airport-operations workspace

This release keeps the single-service, root-only deployment and adds a simpler employee landing view:

- Four plain-language measures: Total Bags, On Track (LOW risk), At Risk (HIGH + MEDIUM), and Flights Today (UTC).
- Quick actions for Scan a Bag, Find a Bag, Flight Information, and Risk Alerts.
- Clear priority queue showing the connection risk, remaining buffer, reason, and recommended next action.
- Role-specific access remains in place: Operators focus on assigned work; Supervisors handle operational exceptions and MCT rules; Admins manage accounts and audit records.
- Existing guided bag handling, QR/barcode scanning, local offline scan queue, bag journey timeline, duplicate scan protection, MCT rules, database readiness check, sign-out/session revocation, and verified-email account recovery are retained.

### Operational and integration boundaries

The camera scanner requires a supported browser, HTTPS, and camera permission. Offline scan events are stored in that browser's local storage until synchronization; clearing browser data can remove pending unsynchronized scans. The app still uses its own recorded flight/bag data and is not connected to Ethiopian Airlines, SITA, airport scanners, passenger manifests, live flight feeds, or interline baggage networks. Do not use it as a certified live airport handling system until authorized integrations, security review, operational validation, and backup/monitoring procedures are completed.

### Version 3.9.0 verification

The release was checked with Python compilation and JavaScript syntax validation. Local SQLite integration checks covered service health, Admin login, baggage registration, scan creation, duplicate scan idempotency, overview/bag/flight endpoints, logout, and rejection of a revoked session. These are local SQLite checks; they do not certify the Render PostgreSQL deployment. No production database or live website was changed by preparing this archive.

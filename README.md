# WingsTrack — Role-Based Operations and Account Recovery Release

**Intelligent Baggage Connection & Tracking System**

WingsTrack is a single-application baggage connection monitoring and handling prototype. It uses one FastAPI service and keeps all application files in the repository root.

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

Keep the existing Render PostgreSQL database and existing environment variables. Add the SMTP and `APP_BASE_URL` variables above. Do not delete or recreate the existing database. The database migration adds the `email`, `email_verified` and `recovery_tokens` structures without deleting existing user, flight or baggage records.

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

These checks were run locally against SQLite with email delivery mocked. A live connection to the Render PostgreSQL database and a real SMTP provider was not available during this review. Verify SMTP delivery and PostgreSQL migration on Render after deployment.

# WingsTrack — Role-Based Operations Release

**Intelligent Baggage Connection & Tracking System**

WingsTrack is a single-application baggage connection monitoring and handling prototype. It uses one FastAPI service and keeps all application files in the repository root.

## Role-based workspaces

- **Admin:** full system and operational overview, user management, account activation, and audit log.
- **Supervisor:** operational monitoring, baggage tracking, connection-risk review, prioritisation, alert resolution, flight visibility, and baggage workflow oversight.
- **Operator:** frontline baggage registration, scanning, flight association, transfer confirmation, loading verification, and bag history. Operators can view operational alerts but cannot prioritise bags, resolve alerts, recalculate risk, manage users, or access audit logs.
- Shared operational information (bag status, flights, scans and alerts) remains visible to the roles that need it for coordinated handling.

The role-specific workspace is selected automatically after each user's username/password login. The familiar light UI design is retained; navigation and work areas are filtered by role.

## Security and access control

Role restrictions are enforced by the API as well as the interface. Hiding a menu item is not treated as a security boundary. User management and audit endpoints are Admin-only. Risk recalculation, prioritisation and alert resolution are restricted to Admin and Supervisor. Frontline baggage actions are available to all three operational roles.

## Individual Operator task assignment

- Admin and Supervisor can assign a bag to an active Operator username from the **Task assignments** workspace.
- Operators see only bags assigned to their own username in the baggage list, overview counts, scan activity and alerts.
- An Operator who registers a new bag automatically becomes its assigned Operator.
- The API also checks ownership before an Operator can view bag history/QR or perform scan, flight-assignment, transfer and loading actions on a bag.
- Admin and Supervisor retain full operational visibility and can reassign a bag when staffing or shift needs change.
- Existing baggage records are retained during deployment. They will initially show as **Unassigned** and must be assigned by Admin or Supervisor before Operators can see them.

The application is a demonstration prototype. It is not connected to Ethiopian Airlines, SITA, airport scanners, passenger manifests, live flight feeds, baggage reconciliation systems, or interline baggage networks. No full browser offline queue/PWA is included. Before operational deployment, complete security review, database backups, monitoring, validated MCT/flight data, authorised integrations, and airport operational testing.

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

Keep the existing Render PostgreSQL database and environment variables. Do not commit `.env`, database URLs, passwords, or secret keys to GitHub.

Required environment variables:

- `DATABASE_URL`
- `SECRET_KEY` (at least 32 characters)
- `ADMIN_USERNAME`
- `ADMIN_PASSWORD` (at least 12 characters for initial Admin bootstrap)

Do not delete or recreate the existing database when deploying this update.

## Verification

Local automated checks performed for this release:

- Python compilation and JavaScript syntax check.
- Admin, Supervisor and Operator login.
- Shared operational read access.
- Admin-only user management and audit log access.
- Supervisor-only risk management and operator assignment actions.
- Operator task isolation across baggage lists, overview counts, scan activity, alerts, history and workflow endpoints.
- Operator-created baggage is automatically assigned to the creating Operator.
- Operators denied access to another Operator's baggage, risk-management actions, user management, audit logs and unknown mutation actions.

These are local tests against SQLite, not a live Render PostgreSQL integration test. After deployment, repeat the role tests on the live service.

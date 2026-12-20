# WingsTrack

**Intelligent Baggage Connection & Tracking System** — single-repository FastAPI prototype with an integrated responsive operations dashboard.

## Current prototype features
- Responsive light operations dashboard.
- Baggage search and risk/status filters.
- Arrived → Transfer → Sorting → Loaded journey indicator.
- HIGH / MEDIUM / LOW risk labels and active alerts.
- Prioritise bag, resolve alert, register bag, scan activity and onward flight views.
- API endpoints for overview, bags, scans, flights, alerts and risk recalculation.

## Run locally
```bash
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```
Open `http://localhost:8000`.

## Render deployment (one Web Service)
- Runtime: Python 3
- Root Directory: leave blank
- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Health Check Path: `/health`

No `render.yaml` is required.

## Current limitations
This is a demonstration prototype using sample records and SQLite. It is not connected to SITA, any airline, airport scanners, passenger manifests, live flight feeds or real baggage events. SQLite data on a typical Render Web Service filesystem is not durable across all redeploy/restart scenarios. Do not use this build for live airport operations or real passenger data.

## Next engineering phase
The next release is intended to add managed PostgreSQL persistence, secure login, Admin/Supervisor/Operator roles, administrator-managed user accounts and audit logs. Those features are **not included in this baseline package yet**. They must be implemented and tested before being enabled on the deployed service.

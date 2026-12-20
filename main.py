import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from html import escape

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "wingstrack.db"

app = FastAPI(title="WingsTrack", version="1.0.0",
              description="Intelligent Baggage Connection & Tracking System")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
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
        con.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bag_tag TEXT NOT NULL, location TEXT NOT NULL,
            event TEXT NOT NULL, scanned_at TEXT NOT NULL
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

@app.on_event("startup")
def startup():
    init_db()

class BagCreate(BaseModel):
    tag: str
    passenger: str = ""
    origin: str = ""
    onward_flight: str = ""
    connection_deadline: str = ""
    last_location: str = "Transfer Area"

class ScanCreate(BaseModel):
    bag_tag: str
    location: str
    event: str = "Bag scanned"

@app.get("/", response_class=HTMLResponse)
def home():
    return HTML

@app.get("/health")
def health():
    return {"status": "ok", "service": "WingsTrack"}

@app.get("/api/overview")
def overview():
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM bags").fetchone()[0]
        matched = con.execute("SELECT COUNT(*) FROM bags WHERE status='Matched'").fetchone()[0]
        high = con.execute("SELECT COUNT(*) FROM bags WHERE risk='HIGH'").fetchone()[0]
        active = con.execute("SELECT COUNT(*) FROM alerts WHERE resolved=0").fetchone()[0]
        return {"total_bags": total, "matched_bags": matched, "high_risk": high,
                "active_alerts": active, "match_rate": round((matched/total*100) if total else 0, 1)}

@app.get("/api/bags")
def list_bags(q: str = ""):
    with db() as con:
        if q:
            rows = con.execute("""SELECT * FROM bags WHERE tag LIKE ? OR passenger LIKE ?
                                  OR onward_flight LIKE ? ORDER BY id DESC""",
                               (f"%{q}%", f"%{q}%", f"%{q}%")).fetchall()
        else:
            rows = con.execute("SELECT * FROM bags ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

@app.post("/api/bags")
def create_bag(bag: BagCreate):
    now = datetime.now(timezone.utc).isoformat()
    try:
        with db() as con:
            con.execute("""INSERT INTO bags(tag,passenger,origin,onward_flight,connection_deadline,
                            last_location,updated_at) VALUES(?,?,?,?,?,?,?)""",
                        (bag.tag.strip(), bag.passenger, bag.origin, bag.onward_flight,
                         bag.connection_deadline, bag.last_location, now))
        return {"message": "Bag registered", "tag": bag.tag}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="This bag tag already exists")

@app.post("/api/scans")
def add_scan(scan: ScanCreate):
    now = datetime.now(timezone.utc).isoformat()
    with db() as con:
        bag = con.execute("SELECT id FROM bags WHERE tag=?", (scan.bag_tag,)).fetchone()
        if not bag:
            raise HTTPException(status_code=404, detail="Bag tag not found")
        con.execute("INSERT INTO scans(bag_tag,location,event,scanned_at) VALUES(?,?,?,?)",
                    (scan.bag_tag, scan.location, scan.event, now))
        con.execute("UPDATE bags SET last_location=?, updated_at=? WHERE tag=?",
                    (scan.location, now, scan.bag_tag))
    return {"message": "Scan recorded"}

@app.get("/api/scans")
def list_scans():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 100").fetchall()]

@app.get("/api/flights")
def list_flights():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT * FROM flights ORDER BY departure").fetchall()]

@app.get("/api/alerts")
def list_alerts():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT * FROM alerts WHERE resolved=0 ORDER BY id DESC").fetchall()]

@app.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int):
    with db() as con:
        cur = con.execute("UPDATE alerts SET resolved=1 WHERE id=?", (alert_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert resolved"}

@app.post("/api/risk/recalculate")
def recalculate_risk():
    now = datetime.now(timezone.utc)
    changed = 0
    with db() as con:
        bags = con.execute("SELECT * FROM bags").fetchall()
        for bag in bags:
            flight = con.execute("SELECT departure FROM flights WHERE flight_no=?",
                                 (bag["onward_flight"],)).fetchone()
            risk = "LOW"
            if flight:
                try:
                    dep = datetime.fromisoformat(flight["departure"].replace("Z", "+00:00"))
                    if dep.tzinfo is None:
                        dep = dep.replace(tzinfo=timezone.utc)
                    mins = (dep - now).total_seconds()/60
                    if mins <= 45 and bag["status"] != "Matched":
                        risk = "HIGH"
                    elif mins <= 90 and bag["status"] != "Matched":
                        risk = "MEDIUM"
                except Exception:
                    pass
            if risk != bag["risk"]:
                changed += 1
                con.execute("UPDATE bags SET risk=?, updated_at=? WHERE tag=?",
                            (risk, now.isoformat(), bag["tag"]))
                if risk == "HIGH":
                    con.execute("INSERT INTO alerts(bag_tag,severity,message,created_at) VALUES(?,?,?,?)",
                                (bag["tag"], "HIGH", "Connection risk recalculated: urgent handling required", now.isoformat()))
    return {"message": "Risk recalculation complete", "updated_bags": changed}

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
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--ink);font:14px Inter,Arial,sans-serif}.app{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:246px;background:var(--navy);color:#fff;padding:24px 16px;display:flex;flex-direction:column;z-index:5}.brand{display:flex;align-items:center;gap:11px;padding:2px 10px 27px;border-bottom:1px solid rgba(255,255,255,.12)}.brandmark{width:36px;height:36px;border-radius:11px;background:linear-gradient(145deg,#D4BD8D,#A98A50);display:grid;place-items:center;color:var(--navy);font-size:20px;font-weight:800}.brandname{font:700 21px 'Space Grotesk',sans-serif;letter-spacing:-.5px}.brandname span{color:#D4BD8D}.brandtag{font-size:9px;letter-spacing:1.1px;color:#AFC0D0;margin-top:3px}.navlabel{font-size:10px;font-weight:700;letter-spacing:1.3px;color:#8297AA;padding:26px 12px 9px}.nav a{display:flex;align-items:center;gap:12px;padding:11px 13px;border-radius:9px;color:#C5D1DC;text-decoration:none;margin:3px 0;font-weight:500}.nav a.active,.nav a:hover{background:rgba(255,255,255,.11);color:#fff}.nav .ico{width:19px;text-align:center;font-size:16px}.sidebar-bottom{margin-top:auto;padding:15px 12px 4px;border-top:1px solid rgba(255,255,255,.12);color:#AFC0D0;font-size:11px;line-height:1.7}.sidebar-bottom b{color:#E4D4B4}.main{margin-left:246px;min-width:0}.topbar{height:70px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 32px;position:sticky;top:0;z-index:4}.crumb{font-size:12px;color:var(--muted)}.crumb b{color:var(--ink);font-weight:600}.topright{display:flex;align-items:center;gap:13px}.live{display:flex;align-items:center;gap:7px;font-size:11px;color:var(--green);font-weight:700;background:var(--green-bg);padding:7px 10px;border-radius:20px}.dot{width:7px;height:7px;border-radius:50%;background:#22A06B;box-shadow:0 0 0 3px rgba(34,160,107,.13)}.demo{font-size:11px;color:#806B43;background:#F8F3E9;border:1px solid #EDE2CC;border-radius:20px;padding:7px 11px}.avatar{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;background:#E8EFF5;color:var(--navy);font-weight:700;font-size:12px}.content{max-width:1500px;margin:auto;padding:28px 32px 42px}.pagehead{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;flex-wrap:wrap;margin-bottom:23px}.eyebrow{font-size:10px;letter-spacing:1.35px;color:var(--blue);font-weight:800;margin-bottom:7px}.pagehead h1{font:700 27px 'Space Grotesk',sans-serif;letter-spacing:-.7px;color:var(--navy);margin:0 0 6px}.subtitle{color:var(--muted);font-size:13px}.actions{display:flex;gap:9px;flex-wrap:wrap}button{font:600 12px Inter,Arial;cursor:pointer;border:0;border-radius:8px;padding:10px 14px;transition:.15s}button:hover{transform:translateY(-1px)}.btn-primary{background:var(--navy);color:#fff}.btn-primary:hover{background:#1C3C59}.btn-light{background:#fff;color:var(--navy);border:1px solid var(--line)}.btn-blue{background:var(--blue);color:#fff}.btn-small{padding:7px 10px;font-size:11px}.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:19px}.kpi{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:17px 18px;box-shadow:var(--shadow);position:relative;overflow:hidden}.kpi-top{display:flex;align-items:center;justify-content:space-between;color:var(--muted);font-size:11px;font-weight:600}.kpi-icon{width:31px;height:31px;border-radius:9px;display:grid;place-items:center;background:var(--blue-soft);color:var(--blue);font-size:15px}.kpi-num{font:700 29px 'Space Grotesk',sans-serif;color:var(--navy);margin:10px 0 3px}.kpi-foot{font-size:10px;color:var(--muted)}.kpi.alert-kpi .kpi-icon{background:var(--red-bg);color:var(--red)}.kpi.alert-kpi .kpi-num{color:var(--red)}.kpi.match-kpi .kpi-icon{background:var(--green-bg);color:var(--green)}.kpi.risk-kpi .kpi-icon{background:var(--amber-bg);color:var(--amber)}.grid-main{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(290px,.9fr);gap:16px;align-items:start}.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);min-width:0}.panel-head{padding:17px 19px 13px;display:flex;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid var(--line)}.panel-title{font:700 15px 'Space Grotesk',sans-serif;color:var(--navy)}.panel-sub{font-size:10px;color:var(--muted);margin-top:4px}.panel-body{padding:15px 18px}.count{font-size:10px;color:var(--muted);background:var(--surface2);border:1px solid var(--line);padding:5px 8px;border-radius:20px}.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:13px}.filters input,.filters select,.formgrid input,.formgrid select{font:12px Inter;background:#fff;color:var(--ink);border:1px solid #DCE4ED;border-radius:8px;padding:9px 11px;outline:none}.filters input:focus,.filters select:focus,.formgrid input:focus,.formgrid select:focus{border-color:#6CB5DE;box-shadow:0 0 0 3px rgba(22,135,201,.09)}.filters input{flex:1;min-width:170px}.filters select{min-width:115px}.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:11px;white-space:nowrap}th{text-align:left;color:#8290A0;font-size:9px;letter-spacing:.65px;font-weight:700;padding:11px 10px;background:#FAFBFD;border-bottom:1px solid var(--line)}td{padding:12px 10px;border-bottom:1px solid #EDF1F5;color:#425267}tbody tr:hover{background:#F8FBFE}tbody tr:last-child td{border-bottom:0}.bagid{font-weight:700;color:var(--navy);font-size:11px}.passenger{font-size:10px;color:#94A0AE;margin-top:3px}.riskrow{background:#FFF9F8!important;box-shadow:inset 3px 0 0 #E36A70}.risk{display:inline-flex;align-items:center;gap:5px;border-radius:20px;padding:5px 8px;font-size:9px;font-weight:800;letter-spacing:.3px}.risk:before{content:'';width:6px;height:6px;border-radius:50%;background:currentColor}.risk.HIGH{background:var(--red-bg);color:var(--red)}.risk.MEDIUM{background:var(--amber-bg);color:var(--amber)}.risk.LOW{background:var(--green-bg);color:var(--green)}.status{font-size:10px;font-weight:600;color:#64748B}.progress{display:flex;align-items:center;gap:3px;width:92px}.progress i{height:4px;flex:1;border-radius:5px;background:#E5EAF0}.progress i.done{background:#39A3D5}.progress-label{font-size:9px;color:#8A97A6;margin-top:4px}.empty{padding:25px!important;text-align:center;color:var(--muted)}.alert-item{padding:12px 0;border-bottom:1px solid #EDF1F5}.alert-item:last-child{border-bottom:0}.alerttop{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:7px}.alertbag{font-size:11px;font-weight:700;color:var(--navy)}.alertmsg{font-size:11px;color:#566579;line-height:1.5}.alerttime{font-size:9px;color:#9AA5B2;margin-top:5px}.alert-actions{display:flex;gap:7px;margin-top:9px}.textbtn{background:transparent;color:var(--blue);padding:3px 0;font-size:10px}.textbtn.resolve{color:#738196}.alert-empty{padding:22px 8px;text-align:center;color:var(--muted);font-size:12px}.lower-grid{display:grid;grid-template-columns:1fr 1.35fr;gap:16px;margin-top:16px}.formgrid{display:grid;grid-template-columns:1fr 1fr;gap:9px}.formgrid input,.formgrid select{width:100%;min-width:0}.formgrid button{grid-column:1/-1}.statusmsg{font-size:10px;margin-top:10px;min-height:14px;color:var(--muted)}.good{color:var(--green)}.bad{color:var(--red)}.flight-status{font-size:10px;font-weight:600;color:#64748B}.footer{color:#9AA5B2;font-size:10px;text-align:center;padding:24px 8px 0;line-height:1.8}.mobile-brand{display:none}
@media(max-width:1100px){.sidebar{width:210px}.main{margin-left:210px}.content{padding:24px 20px}.topbar{padding:0 20px}.grid-main{grid-template-columns:minmax(0,1.5fr) minmax(260px,.9fr)}}
@media(max-width:850px){.sidebar{width:64px;padding:18px 8px}.brand{padding:0 6px 22px}.brandtext,.navlabel,.nav a .navtext,.sidebar-bottom{display:none}.brandmark{width:38px;height:38px}.nav a{justify-content:center;padding:12px 8px}.nav .ico{font-size:18px}.main{margin-left:64px}.grid-main{grid-template-columns:1fr}.lower-grid{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:540px){.topbar{height:58px;padding:0 13px}.crumb{font-size:10px}.demo{display:none}.content{padding:20px 12px 30px}.pagehead h1{font-size:23px}.subtitle{font-size:11px}.kpis{gap:8px}.kpi{padding:13px}.kpi-num{font-size:24px}.kpi-top{font-size:9px}.kpi-foot{font-size:9px}.panel-head{padding:14px}.panel-body{padding:12px}.formgrid{grid-template-columns:1fr}.formgrid button{grid-column:auto}.filters input{min-width:100%;flex-basis:100%}.filters select{flex:1}.actions{width:100%}.actions button{flex:1}.pagehead{margin-bottom:16px}}
</style></head>
<body><div class="app">
<aside class="sidebar"><div class="brand"><div class="brandmark">W</div><div class="brandtext"><div class="brandname">Wings<span>Track</span></div><div class="brandtag">BAGGAGE INTELLIGENCE</div></div></div>
<nav class="nav"><div class="navlabel">OPERATIONS</div><a class="active" href="#overview"><span class="ico">▦</span><span class="navtext">Overview</span></a><a href="#tracking"><span class="ico">◉</span><span class="navtext">Bag tracking</span></a><a href="#alerts"><span class="ico">♧</span><span class="navtext">Risk alerts</span></a><a href="#scans"><span class="ico">⌁</span><span class="navtext">Scan activity</span></a><div class="navlabel">MANAGEMENT</div><a href="#register"><span class="ico">＋</span><span class="navtext">Register bag</span></a><a href="#flights"><span class="ico">✈</span><span class="navtext">Flight schedule</span></a></nav>
<div class="sidebar-bottom"><b>WingsTrack</b><br>Intelligent Baggage Connection & Tracking System<br><br>Prototype · Demo environment</div></aside>
<div class="main"><div class="topbar"><div class="crumb">WingsTrack <span style="color:#B7C1CC"> / </span> <b>Operations overview</b></div><div class="topright"><div class="live"><span class="dot"></span> SYSTEM ONLINE</div><div class="demo">DEMO DATA</div><div class="avatar">OP</div></div></div>
<main class="content" id="overview">
<div class="pagehead"><div><div class="eyebrow">BAGGAGE CONTROL CENTRE</div><h1>Transfer Operations</h1><div class="subtitle">A clear view of baggage movement, flight connections and handling priorities.</div></div><div class="actions"><button class="btn-light" onclick="recalculate()">↻ Recalculate risk</button><button class="btn-primary" onclick="refreshAll()">Refresh dashboard&nbsp; ↻</button></div></div>
<div class="kpis"><div class="kpi"><div class="kpi-top">TOTAL TRANSFER BAGS <span class="kpi-icon">▣</span></div><div class="kpi-num" id="total">—</div><div class="kpi-foot">Bags currently in the system</div></div><div class="kpi match-kpi"><div class="kpi-top">MATCHED TO FLIGHT <span class="kpi-icon">✓</span></div><div class="kpi-num" id="matched">—</div><div class="kpi-foot">Successful flight associations</div></div><div class="kpi risk-kpi"><div class="kpi-top">HIGH-RISK BAGS <span class="kpi-icon">!</span></div><div class="kpi-num" id="high">—</div><div class="kpi-foot">Require immediate attention</div></div><div class="kpi alert-kpi"><div class="kpi-top">ACTIVE ALERTS <span class="kpi-icon">⚑</span></div><div class="kpi-num" id="alertsCount">—</div><div class="kpi-foot">Unresolved operational alerts</div></div></div>
<div class="grid-main"><section class="panel" id="tracking"><div class="panel-head"><div><div class="panel-title">Transfer bag tracking</div><div class="panel-sub">Monitor each bag's connection journey and current handling status.</div></div><span class="count" id="bagCount">— records</span></div><div class="panel-body"><div class="filters"><input id="search" placeholder="Search bag tag, passenger or flight…" oninput="loadBags()"><select id="riskFilter" onchange="loadBags()"><option value="">All risk levels</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select><select id="statusFilter" onchange="loadBags()"><option value="">All statuses</option><option>In Transit</option><option>Matched</option><option>Awaiting Scan</option></select></div><div class="tablewrap"><table><thead><tr><th>BAG IDENTIFICATION</th><th>ONWARD FLIGHT</th><th>JOURNEY</th><th>LAST LOCATION</th><th>STATUS</th><th>RISK</th><th>ACTION</th></tr></thead><tbody id="bags"><tr><td colspan="7" class="empty">Loading baggage records…</td></tr></tbody></table></div><div class="statusmsg" id="bagStatus"></div></div></section>
<section class="panel" id="alerts"><div class="panel-head"><div><div class="panel-title">Connection risk alerts</div><div class="panel-sub">Prioritised handling notifications</div></div><span class="count" id="alertCount">Active</span></div><div class="panel-body" id="alertList"><div class="alert-empty">Loading alerts…</div></div></section></div>
<div class="lower-grid"><section class="panel" id="register"><div class="panel-head"><div><div class="panel-title">Register a transfer bag</div><div class="panel-sub">Add a baggage record to the operations list.</div></div><span class="count">NEW RECORD</span></div><div class="panel-body"><form class="formgrid" id="bagForm"><input name="tag" placeholder="Bag tag number *" required><input name="passenger" placeholder="Passenger reference"><input name="origin" placeholder="Origin airport / city"><input name="onward_flight" placeholder="Onward flight number"><input name="connection_deadline" placeholder="Connection deadline (optional)"><input name="last_location" placeholder="Current location" value="Transfer Area"><button class="btn-primary" type="submit">＋&nbsp; Register bag</button></form><div class="statusmsg" id="formStatus"></div></div></section>
<section class="panel" id="scans"><div class="panel-head"><div><div class="panel-title">Recent scan activity</div><div class="panel-sub">Latest recorded baggage handling events.</div></div><span class="count">LATEST EVENTS</span></div><div class="panel-body"><div class="tablewrap"><table><thead><tr><th>BAG TAG</th><th>LOCATION</th><th>SCAN EVENT</th><th>RECORDED AT</th></tr></thead><tbody id="scansBody"><tr><td colspan="4" class="empty">Loading scan events…</td></tr></tbody></table></div></div></section></div>
<section class="panel" id="flights" style="margin-top:16px"><div class="panel-head"><div><div class="panel-title">Onward flight schedule</div><div class="panel-sub">Flights associated with transfer baggage records.</div></div><span class="count">FLIGHT OPERATIONS</span></div><div class="panel-body"><div class="tablewrap"><table><thead><tr><th>FLIGHT</th><th>DESTINATION</th><th>DEPARTURE (UTC)</th><th>FLIGHT STATUS</th></tr></thead><tbody id="flightsBody"><tr><td colspan="4" class="empty">Loading flights…</td></tr></tbody></table></div></div></section>
<div class="footer">WingsTrack · Intelligent Baggage Connection & Tracking System<br>Part of the Wings brand family · Prototype with sample data only · Not connected to live airline or airport systems.</div>
</main></div></div>
<script>
const $=id=>document.getElementById(id);const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path,opts={}){const r=await fetch(path,{headers:{"Content-Type":"application/json"},...opts});if(!r.ok){let e="Request failed";try{e=(await r.json()).detail||e}catch{}throw new Error(e)}return r.json()}
function fmt(s){if(!s)return "—";let d=new Date(s);return isNaN(d)?esc(s):d.toLocaleString([], {month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit'})}
async function loadOverview(){let d=await api('/api/overview');$('total').textContent=d.total_bags;$('matched').textContent=d.matched_bags;$('high').textContent=d.high_risk;$('alertsCount').textContent=d.active_alerts}
function progressFor(x){let t=((x.last_location||'')+' '+(x.status||'')).toLowerCase();let n=1;if(t.includes('transfer')||t.includes('sorting')||t.includes('sort'))n=2;if(t.includes('sort'))n=3;if(t.includes('load')||t.includes('loaded')||t.includes('matched'))n=4;return `<div class="progress">${[1,2,3,4].map(i=>`<i class="${i<=n?'done':''}"></i>`).join('')}</div><div class="progress-label">${['Arrived','Transfer','Sorting','Loaded'][n-1]}</div>`}
async function loadBags(){try{let rows=await api('/api/bags?q='+encodeURIComponent($('search').value));let risk=$('riskFilter').value,status=$('statusFilter').value;if(risk)rows=rows.filter(x=>x.risk===risk);if(status)rows=rows.filter(x=>x.status===status);$('bagCount').textContent=rows.length+' records';$('bags').innerHTML=rows.map(x=>`<tr class="${x.risk==='HIGH'?'riskrow':''}"><td><div class="bagid">${esc(x.tag)}</div><div class="passenger">${esc(x.passenger||'Passenger not specified')}</div></td><td><b>${esc(x.onward_flight||'—')}</b></td><td>${progressFor(x)}</td><td>${esc(x.last_location||'—')}</td><td><span class="status">${esc(x.status)}</span></td><td><span class="risk ${esc(x.risk)}">${esc(x.risk)}</span></td><td><button class="btn-light btn-small" onclick="prioritiseBag('${esc(x.tag)}')">Prioritise</button></td></tr>`).join('')||'<tr><td colspan="7" class="empty">No baggage records match these filters.</td></tr>';$('bagStatus').textContent='Showing '+rows.length+' baggage record(s).'}catch(e){$('bagStatus').textContent=e.message}}
async function loadAlerts(){let rows=await api('/api/alerts');$('alertCount').textContent=rows.length+' active';$('alertList').innerHTML=rows.map(x=>`<div class="alert-item"><div class="alerttop"><span class="risk ${esc(x.severity)}">${esc(x.severity)} RISK</span><span class="alertbag">${esc(x.bag_tag)}</span></div><div class="alertmsg">${esc(x.message)}</div><div class="alerttime">${fmt(x.created_at)}</div><div class="alert-actions"><button class="textbtn" onclick="prioritiseBag('${esc(x.bag_tag)}')">Prioritise bag →</button><button class="textbtn resolve" onclick="resolveAlert(${x.id})">Resolve alert</button></div></div>`).join('')||'<div class="alert-empty">✓ No active connection alerts.<br>All monitored bags are clear.</div>'}
async function loadScans(){let rows=await api('/api/scans');$('scansBody').innerHTML=rows.slice(0,8).map(x=>`<tr><td><b>${esc(x.bag_tag)}</b></td><td>${esc(x.location)}</td><td>${esc(x.event)}</td><td>${fmt(x.scanned_at)}</td></tr>`).join('')||'<tr><td colspan="4" class="empty">No scan events recorded.</td></tr>'}
async function loadFlights(){let rows=await api('/api/flights');$('flightsBody').innerHTML=rows.map(x=>`<tr><td><b>${esc(x.flight_no)}</b></td><td>${esc(x.destination)}</td><td>${fmt(x.departure)}</td><td><span class="flight-status">${esc(x.status)}</span></td></tr>`).join('')||'<tr><td colspan="4" class="empty">No flights available.</td></tr>'}
async function refreshAll(){try{await Promise.all([loadOverview(),loadBags(),loadAlerts(),loadScans(),loadFlights()])}catch(e){console.error(e)}}
async function prioritiseBag(tag){try{await api('/api/bags/'+encodeURIComponent(tag)+'/prioritise',{method:'POST'});await refreshAll()}catch(e){alert(e.message)}}
async function resolveAlert(id){try{await api('/api/alerts/'+id+'/resolve',{method:'POST'});await refreshAll()}catch(e){alert(e.message)}}
async function recalculate(){try{let r=await api('/api/risk/recalculate',{method:'POST'});alert(r.message+'; updated bags: '+r.updated_bags);await refreshAll()}catch(e){alert(e.message)}}
$('bagForm').addEventListener('submit',async e=>{e.preventDefault();let data=Object.fromEntries(new FormData(e.target).entries());try{await api('/api/bags',{method:'POST',body:JSON.stringify(data)});$('formStatus').textContent='Bag registered successfully.';$('formStatus').className='statusmsg good';e.target.reset();await refreshAll()}catch(err){$('formStatus').textContent=err.message;$('formStatus').className='statusmsg bad'}});
refreshAll();setInterval(refreshAll,60000);
</script></body></html>"""

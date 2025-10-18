from fastapi import FastAPI, Request, BackgroundTasks
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import List, Optional
from models import init_db, SessionLocal, Event, Alert
from rules import run_all_rules
from datetime import datetime, timedelta
import threading, time
from jinja2 import Template

init_db()
app = FastAPI()

class EventIn(BaseModel):
    host: str
    source_ip: str
    event_type: str
    username: Optional[str] = None
    dest_port: Optional[int] = None
    raw: Optional[str] = None
    extra_json: Optional[str] = None

@app.post("/ingest")
def ingest(events: List[EventIn]):
    db = SessionLocal()
    for e in events:
        db.add(Event(host=e.host, source_ip=e.source_ip, event_type=e.event_type,
                     username=e.username, dest_port=e.dest_port, raw=e.raw, extra_json=e.extra_json))
    db.commit()
    db.close()
    return {"status": "ok", "count": len(events)}

# Simple background thread to run rules every 30s
def scheduler():
    while True:
        db = SessionLocal()
        run_all_rules(db)
        db.close()
        time.sleep(30)

threading.Thread(target=scheduler, daemon=True).start()

INDEX_TEMPLATE = Template("""
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Mini SIEM</title>
<style>
body{font-family:system-ui;margin:24px;background:#0b1220;color:#e9eef9}
.card{background:#121a2b;padding:16px;border-radius:14px;margin-bottom:16px}
h1{margin:0 0 12px 0}
small{color:#9fb0d6}
table{width:100%;border-collapse:collapse}
th,td{padding:8px;border-bottom:1px solid #24314a}
.sev-high{color:#ff6b6b}.sev-medium{color:#ffd166}.sev-low{color:#7dd3fc}
</style></head><body>
<h1>Mini SIEM</h1>
<div class="card">
  <h3>Recent Alerts</h3>
  <table>
    <tr><th>Time (UTC)</th><th>Rule</th><th>Severity</th><th>Summary</th></tr>
    {% for a in alerts %}
    <tr>
      <td>{{ a.ts }}</td>
      <td>{{ a.rule_name }}</td>
      <td class="sev-{{ 'high' if a.severity=='high' else ('medium' if a.severity=='medium' else 'low') }}">{{ a.severity }}</td>
      <td>{{ a.summary }}</td>
    </tr>
    {% endfor %}
  </table>
  <small>Showing last {{ minutes }} minutes</small>
</div>
</body></html>
""")

@app.get("/", response_class=HTMLResponse)
def index(minutes: int = 60):
    db = SessionLocal()
    since = datetime.utcnow() - timedelta(minutes=minutes)
    alerts = db.query(Alert).filter(Alert.ts >= since).order_by(Alert.ts.desc()).limit(200).all()
    db.close()
    return INDEX_TEMPLATE.render(alerts=alerts, minutes=minutes)

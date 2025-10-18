from datetime import datetime, timedelta
from sqlalchemy import select, func
from models import SessionLocal, Event, Alert

def insert_alert(db, rule_name, severity, summary, details):
    db.add(Alert(rule_name=rule_name, severity=severity, summary=summary, details_json=str(details)))
    db.commit()

def rule_bruteforce(db, window_minutes=5, threshold=5):
    since = datetime.utcnow() - timedelta(minutes=window_minutes)
    stmt = select(Event.source_ip, Event.username, func.count().label("c")).where(
        Event.ts >= since, Event.event_type == "auth_fail"
    ).group_by(Event.source_ip, Event.username).having(func.count() >= threshold)
    for src, user, c in db.execute(stmt).all():
        insert_alert(db, "brute_force", "high",
                     f"{c} failed logins for {user} from {src} in {window_minutes}m",
                     {"source_ip": src, "username": user, "count": c})

def rule_portscan(db, window_minutes=2, threshold=20):
    since = datetime.utcnow() - timedelta(minutes=window_minutes)
    stmt = select(Event.source_ip, func.count(func.distinct(Event.dest_port)).label("ports")).where(
        Event.ts >= since, Event.event_type == "conn", Event.dest_port.isnot(None)
    ).group_by(Event.source_ip).having(func.count(func.distinct(Event.dest_port)) >= threshold)
    for src, ports in db.execute(stmt).all():
        insert_alert(db, "port_scan", "medium",
                     f"Port scan suspected: {src} hit {ports} ports in {window_minutes}m",
                     {"source_ip": src, "unique_ports": ports})

def rule_privilege_fail(db, window_minutes=5, threshold=3):
    since = datetime.utcnow() - timedelta(minutes=window_minutes)
    stmt = select(Event.host, func.count().label("c")).where(
        Event.ts >= since, Event.event_type == "sudo_fail"
    ).group_by(Event.host).having(func.count() >= threshold)
    for host, c in db.execute(stmt).all():
        insert_alert(db, "priv_esc_fail", "medium",
                     f"{c} sudo failures on {host} in {window_minutes}m",
                     {"host": host, "count": c})

def run_all_rules(db):
    rule_bruteforce(db)
    rule_portscan(db)
    rule_privilege_fail(db)

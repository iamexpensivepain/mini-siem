from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime

engine = create_engine("sqlite:///mini_siem.db", future=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, future=True)
Base = declarative_base()

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    ts = Column(DateTime, default=datetime.utcnow, index=True)
    host = Column(String(128))
    source_ip = Column(String(64))
    event_type = Column(String(64), index=True)  # e.g., auth_fail, conn
    username = Column(String(128), nullable=True)
    dest_port = Column(Integer, nullable=True)
    raw = Column(Text)
    extra_json = Column(Text)

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True)
    ts = Column(DateTime, default=datetime.utcnow, index=True)
    rule_name = Column(String(128), index=True)
    severity = Column(String(16))  # low/med/high
    summary = Column(String(512))
    details_json = Column(Text)

def init_db():
    Base.metadata.create_all(engine)

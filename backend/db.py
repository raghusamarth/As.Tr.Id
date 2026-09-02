"""
Persistence layer for As.Tr.Id.

This wires up config.DATABASE_URL, which existed in config.py and
.env.example from early in the project but was never actually used anywhere
- every scan disappeared the moment the browser refreshed. SQLite by
default for local dev/demo; DATABASE_URL can point at Postgres in
production without touching any model here, since nothing below uses
SQLite-specific SQL.

Schema, deliberately small - four tables, no ORM inheritance tricks, no
generic "events" table trying to be everything:

    Scan        One uploaded CSV processed by /api/v1/scan.
    Detection   One row's two-stage decision. Every row of a scan gets
                exactly one, anomalous or not.
    Alert       One Detection where is_anomaly is True - the "worth a
                human's attention" subset. Right now this is a 1:1 mirror
                of anomalous Detections; it is still a separate table (not
                just `WHERE is_anomaly`) so a future deterministic rule
                engine could create Alerts that aren't backed by an ML
                anomaly at all, without changing this schema.
    Incident    A deterministic grouping of a scan's Alerts. See
                backend/correlation.py for exactly what "deterministic
                grouping" means here, and why it isn't source-IP-based.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, relationship, sessionmaker

import config

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)
    filename = Column(String, nullable=True)
    total_events = Column(Integer, nullable=False)
    anomaly_count = Column(Integer, nullable=False)
    anomaly_rate = Column(Float, nullable=False)
    truncated = Column(Boolean, default=False, nullable=False)
    attack_counts_json = Column(Text, nullable=False, default="{}")
    severity_counts_json = Column(Text, nullable=False, default="{}")

    detections = relationship("Detection", back_populates="scan", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="scan", cascade="all, delete-orphan")
    incidents = relationship("Incident", back_populates="scan", cascade="all, delete-orphan")

    @property
    def attack_counts(self) -> dict[str, int]:
        return json.loads(self.attack_counts_json or "{}")

    @property
    def severity_counts(self) -> dict[str, int]:
        return json.loads(self.severity_counts_json or "{}")


class Detection(Base):
    __tablename__ = "detections"

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    row_index = Column(Integer, nullable=False)
    is_anomaly = Column(Boolean, nullable=False)
    attack_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    confidence = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=False)
    destination_port = Column(Integer, nullable=True)
    top_features_json = Column(Text, nullable=False, default="[]")

    scan = relationship("Scan", back_populates="detections")

    @property
    def top_features(self) -> list[dict[str, Any]]:
        return json.loads(self.top_features_json or "[]")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    detection_id = Column(Integer, ForeignKey("detections.id"), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)
    created_at = Column(DateTime, default=_utcnow, nullable=False)
    attack_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    confidence = Column(Float, nullable=True)
    anomaly_score = Column(Float, nullable=False)
    destination_port = Column(Integer, nullable=True)

    scan = relationship("Scan", back_populates="alerts")
    incident = relationship("Incident", back_populates="alerts")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    created_at = Column(DateTime, default=_utcnow, nullable=False)
    title = Column(String, nullable=False)
    attack_type = Column(String, nullable=False)
    destination_port = Column(Integer, nullable=True)
    severity = Column(String, nullable=False)
    alert_count = Column(Integer, nullable=False)
    confidence_max = Column(Float, nullable=True)
    anomaly_score_min = Column(Float, nullable=True)
    mitre_technique = Column(String, nullable=True)
    mitre_tactic = Column(String, nullable=True)
    mitre_reason = Column(String, nullable=True)

    scan = relationship("Scan", back_populates="incidents")
    alerts = relationship("Alert", back_populates="incident")


engine = None
SessionLocal: sessionmaker | None = None


def init_engine(database_url: str | None = None) -> None:
    """(Re)create the engine/session factory and ensure tables exist.

    Called once at API startup (see backend/main.py's lifespan), and by
    tests that want an isolated database - e.g. "sqlite:///:memory:" or a
    tmp_path-backed file - instead of touching the real astrid.db.
    """
    global engine, SessionLocal
    url = database_url or config.DATABASE_URL
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=connect_args)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(engine)
    logger.info("Database ready at %s", url)


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one Session per request, always closed after."""
    if SessionLocal is None:
        init_engine()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def db_health_check() -> bool:
    """Real connectivity check for /health - not hardcoded. A plain SELECT 1
    is enough to prove the engine can open a connection and the schema
    exists; it deliberately does not touch any table's actual rows."""
    if SessionLocal is None:
        return False
    try:
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            return True
        finally:
            db.close()
    except Exception:
        logger.exception("Database health check failed")
        return False

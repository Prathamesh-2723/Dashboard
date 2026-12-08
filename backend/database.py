"""
backend/database.py
=============================================================================
Persistent SQLite + SQLAlchemy Backend Data Store for the Explainable AI SOC.
Manages:
  1. flow_windows      : All 30s (or configurable) behavioral flow feature windows
  2. ingested_sessions : Metadata for uploaded/analyzed PCAP sessions
  3. audit_logs        : Persistent, chronological SOC security audit trail
  4. soc_settings      : Persistent admin calibration & privacy settings
  5. model_registry    : Versioned ML model lifecycle and evaluation history
=============================================================================
"""

import os
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pandas as pd
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
    desc,
    event,
)
from sqlalchemy.orm import declarative_base, sessionmaker

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
BACKEND_DB_PATH = os.path.join(DATA_DIR, "soc_backend.db")
SEED_CSV_PATH = os.path.join(DATA_DIR, "network_flow_windows.csv")

os.makedirs(DATA_DIR, exist_ok=True)

DATABASE_URL = f"sqlite:///{BACKEND_DB_PATH}"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False, "timeout": 15})


@event.listens_for(engine, "connect")
def _set_sqlite_pragma(dbapi_connection, _connection_record):
    try:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.close()
    except Exception:
        pass


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# =============================================================================
# ORM MODELS
# =============================================================================
class FlowWindowRecord(Base):
    __tablename__ = "flow_windows"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), index=True, nullable=False)
    window_id = Column(String(96), unique=True, index=True, nullable=False)
    window_idx = Column(Integer, nullable=False, default=0)
    window_start_sec = Column(Integer, nullable=False, default=0)
    source_file = Column(String(255), nullable=False)
    client_ip = Column(String(64), nullable=False, default="203.0.113.10")

    true_class = Column("class", String(32), nullable=False, default="UNKNOWN")
    predicted_class = Column(String(32), nullable=False, default="HUMAN")
    prob_human = Column(Float, nullable=False, default=0.333)
    prob_bot = Column(Float, nullable=False, default=0.333)
    prob_agent = Column(Float, nullable=False, default=0.334)
    confidence = Column(Float, nullable=False, default=0.334)
    is_uncertain = Column(Boolean, nullable=False, default=False)

    num_flows = Column(Integer, nullable=False, default=0)
    total_packets = Column(Integer, nullable=False, default=0)
    total_bytes = Column(Integer, nullable=False, default=0)
    bytes_out = Column(Integer, nullable=False, default=0)
    bytes_in = Column(Integer, nullable=False, default=0)
    in_out_ratio = Column(Float, nullable=False, default=1.0)
    mean_gap = Column(Float, nullable=False, default=0.0)
    std_gap = Column(Float, nullable=False, default=0.0)
    min_gap = Column(Float, nullable=False, default=0.0)
    max_gap = Column(Float, nullable=False, default=0.0)
    timing_entropy = Column(Float, nullable=False, default=0.0)
    burstiness = Column(Float, nullable=False, default=0.0)
    mean_flow_duration_ms = Column(Float, nullable=False, default=0.0)
    std_flow_duration_ms = Column(Float, nullable=False, default=0.0)
    concurrent_flows_max = Column(Integer, nullable=False, default=1)
    unique_dst_ips = Column(Integer, nullable=False, default=1)
    mean_pkt_size = Column(Float, nullable=False, default=0.0)
    std_pkt_size = Column(Float, nullable=False, default=0.0)
    pct_small_flows = Column(Float, nullable=False, default=0.0)
    pct_large_flows = Column(Float, nullable=False, default=0.0)
    pct_tcp = Column(Float, nullable=False, default=1.0)
    pct_udp = Column(Float, nullable=False, default=0.0)
    pct_dns = Column(Float, nullable=False, default=0.0)
    pct_quic = Column(Float, nullable=False, default=0.0)
    pct_tls = Column(Float, nullable=False, default=0.0)
    unique_sni = Column(Integer, nullable=False, default=1)
    pct_flows_with_sni = Column(Float, nullable=False, default=0.0)
    unique_ja3 = Column(Integer, nullable=False, default=1)
    top_ja3 = Column(String(255), nullable=False, default="771,4865-4866-4867,0-23-65281,29-23-24,0")
    is_ingested = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "window_id": self.window_id,
            "window_idx": self.window_idx,
            "window_start_sec": self.window_start_sec,
            "source_file": self.source_file,
            "client_ip": self.client_ip,
            "class": self.true_class,
            "predicted_class": self.predicted_class,
            "prob_human": float(self.prob_human),
            "prob_bot": float(self.prob_bot),
            "prob_agent": float(self.prob_agent),
            "confidence": float(self.confidence),
            "is_uncertain": bool(self.is_uncertain),
            "num_flows": int(self.num_flows),
            "total_packets": int(self.total_packets),
            "total_bytes": int(self.total_bytes),
            "bytes_out": int(self.bytes_out),
            "bytes_in": int(self.bytes_in),
            "in_out_ratio": float(self.in_out_ratio),
            "mean_gap": float(self.mean_gap),
            "std_gap": float(self.std_gap),
            "min_gap": float(self.min_gap),
            "max_gap": float(self.max_gap),
            "timing_entropy": float(self.timing_entropy),
            "burstiness": float(self.burstiness),
            "mean_flow_duration_ms": float(self.mean_flow_duration_ms),
            "std_flow_duration_ms": float(self.std_flow_duration_ms),
            "concurrent_flows_max": int(self.concurrent_flows_max),
            "unique_dst_ips": int(self.unique_dst_ips),
            "mean_pkt_size": float(self.mean_pkt_size),
            "std_pkt_size": float(self.std_pkt_size),
            "pct_small_flows": float(self.pct_small_flows),
            "pct_large_flows": float(self.pct_large_flows),
            "pct_tcp": float(self.pct_tcp),
            "pct_udp": float(self.pct_udp),
            "pct_dns": float(self.pct_dns),
            "pct_quic": float(self.pct_quic),
            "pct_tls": float(self.pct_tls),
            "unique_sni": int(self.unique_sni),
            "pct_flows_with_sni": float(self.pct_flows_with_sni),
            "unique_ja3": int(self.unique_ja3),
            "top_ja3": self.top_ja3,
        }


class IngestedSessionRecord(Base):
    __tablename__ = "ingested_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), unique=True, index=True, nullable=False)
    file_name = Column(String(255), nullable=False)
    client_ip = Column(String(64), nullable=False)
    window_size_sec = Column(Integer, nullable=False, default=30)
    min_flows_threshold = Column(Integer, nullable=False, default=2)
    excluded_snis_json = Column(Text, default="[]")
    total_packets = Column(Integer, nullable=False, default=0)
    total_bytes = Column(Integer, nullable=False, default=0)
    num_windows = Column(Integer, nullable=False, default=0)
    inferred_class = Column(String(32), nullable=False)
    confidence = Column(Float, nullable=False)
    uploaded_by = Column(String(120), nullable=False, default="system")
    created_at = Column(DateTime, default=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "file_name": self.file_name,
            "client_ip": self.client_ip,
            "window_size_sec": self.window_size_sec,
            "min_flows_threshold": self.min_flows_threshold,
            "excluded_snis": json.loads(self.excluded_snis_json or "[]"),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "num_windows": self.num_windows,
            "inferred_class": self.inferred_class,
            "confidence": round(float(self.confidence), 4),
            "uploaded_by": self.uploaded_by,
            "created_at": self.created_at.strftime("%Y-%m-%d %H:%M:%S") if self.created_at else "",
        }


class AuditLogRecord(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(String(32), nullable=False)
    user = Column(String(120), nullable=False)
    role = Column(String(64), nullable=False)
    action = Column(String(120), nullable=False)
    target = Column(String(255), nullable=False)
    status = Column(String(64), nullable=False, default="Success")
    details = Column(Text, default="")
    created_at = Column(DateTime, default=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "user": self.user,
            "role": self.role,
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "details": self.details,
        }


class SocSettingRecord(Base):
    __tablename__ = "soc_settings"

    key = Column(String(120), primary_key=True)
    value = Column(Text, nullable=False)
    updated_by = Column(String(120), default="system")
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class ModelRegistryRecord(Base):
    __tablename__ = "model_registry"

    id = Column(Integer, primary_key=True, autoincrement=True)
    version = Column(String(64), unique=True, nullable=False)
    algorithm = Column(String(120), nullable=False)
    sessions_trained = Column(Integer, nullable=False)
    windows_trained = Column(Integer, nullable=False)
    accuracy = Column(Float, nullable=False)
    macro_f1 = Column(Float, nullable=False)
    brier_score = Column(Float, nullable=False)
    latency_ms = Column(Float, nullable=False)
    artifact_path = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    trained_at = Column(DateTime, default=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "sessions_trained": self.sessions_trained,
            "windows_trained": self.windows_trained,
            "accuracy": round(float(self.accuracy), 4),
            "macro_f1": round(float(self.macro_f1), 4),
            "brier_score": round(float(self.brier_score), 4),
            "latency_ms": round(float(self.latency_ms), 2),
            "artifact_path": self.artifact_path,
            "is_active": bool(self.is_active),
            "trained_at": self.trained_at.strftime("%Y-%m-%d %H:%M:%S") if self.trained_at else "",
        }


# =============================================================================
# INITIALIZATION & SEEDING
# =============================================================================
def init_backend_db(db_engine=None) -> None:
    """Initializes backend tables and seeds baseline windows, settings, and audit logs if empty."""
    target_engine = db_engine or engine
    Base.metadata.create_all(bind=target_engine)

    Session = sessionmaker(bind=target_engine)
    session = Session()
    try:
        # 1. Seed default SOC settings
        defaults = {
            "uncertainty_threshold": "0.65",
            "privacy_masking_enabled": "true",
            "active_model_version": "v1.0-gbdt",
        }
        for k, v in defaults.items():
            if not session.query(SocSettingRecord).filter_by(key=k).first():
                session.add(SocSettingRecord(key=k, value=v, updated_by="system"))

        # 2. Seed baseline flow windows from CSV if table is empty
        if session.query(FlowWindowRecord).count() == 0 and os.path.exists(SEED_CSV_PATH):
            df = pd.read_csv(SEED_CSV_PATH)
            records = []
            for _, r in df.iterrows():
                records.append(
                    FlowWindowRecord(
                        session_id=str(r["session_id"]),
                        window_id=str(r["window_id"]),
                        window_idx=int(r["window_idx"]),
                        window_start_sec=int(r["window_start_sec"]),
                        source_file=str(r["source_file"]),
                        client_ip=str(r["client_ip"]),
                        true_class=str(r["class"]),
                        predicted_class=str(r["predicted_class"]),
                        prob_human=float(r["prob_human"]),
                        prob_bot=float(r["prob_bot"]),
                        prob_agent=float(r["prob_agent"]),
                        confidence=float(r["confidence"]),
                        is_uncertain=bool(r["is_uncertain"]),
                        num_flows=int(r["num_flows"]),
                        total_packets=int(r["total_packets"]),
                        total_bytes=int(r["total_bytes"]),
                        bytes_out=int(r["bytes_out"]),
                        bytes_in=int(r["bytes_in"]),
                        in_out_ratio=float(r["in_out_ratio"]),
                        mean_gap=float(r["mean_gap"]),
                        std_gap=float(r["std_gap"]),
                        min_gap=float(r["min_gap"]),
                        max_gap=float(r["max_gap"]),
                        timing_entropy=float(r["timing_entropy"]),
                        burstiness=float(r["burstiness"]),
                        mean_flow_duration_ms=float(r["mean_flow_duration_ms"]),
                        std_flow_duration_ms=float(r["std_flow_duration_ms"]),
                        concurrent_flows_max=int(r["concurrent_flows_max"]),
                        unique_dst_ips=int(r["unique_dst_ips"]),
                        mean_pkt_size=float(r["mean_pkt_size"]),
                        std_pkt_size=float(r["std_pkt_size"]),
                        pct_small_flows=float(r["pct_small_flows"]),
                        pct_large_flows=float(r["pct_large_flows"]),
                        pct_tcp=float(r["pct_tcp"]),
                        pct_udp=float(r["pct_udp"]),
                        pct_dns=float(r["pct_dns"]),
                        pct_quic=float(r["pct_quic"]),
                        pct_tls=float(r["pct_tls"]),
                        unique_sni=int(r["unique_sni"]),
                        pct_flows_with_sni=float(r["pct_flows_with_sni"]),
                        unique_ja3=int(r["unique_ja3"]),
                        top_ja3=str(r["top_ja3"]),
                        is_ingested=False,
                    )
                )
            session.bulk_save_objects(records)

        # 3. Seed baseline audit logs if table is empty
        if session.query(AuditLogRecord).count() == 0:
            seed_logs = [
                AuditLogRecord(
                    timestamp="2026-10-26 15:42:10",
                    user="Analyst Alex",
                    role="User (Analyst)",
                    action="Investigated Session",
                    target="SES-AGE-01",
                    status="Success",
                    details="Viewed local SHAP attributions and behavioral features",
                ),
                AuditLogRecord(
                    timestamp="2026-10-26 16:04:22",
                    user="Analyst Alex",
                    role="User (Analyst)",
                    action="Exported Threat Report",
                    target="SES-HUM-01",
                    status="Success",
                    details="Downloaded HTML audit report",
                ),
                AuditLogRecord(
                    timestamp="2026-10-26 16:30:15",
                    user="Admin Sarah",
                    role="Admin",
                    action="Threshold Update",
                    target="UNCERTAINTY_THRESHOLD",
                    status="Updated",
                    details="Tuned boundary from 0.60 to 0.65",
                ),
                AuditLogRecord(
                    timestamp="2026-10-26 16:45:00",
                    user="Admin Sarah",
                    role="Admin",
                    action="Backend Initialized",
                    target="soc_backend.db",
                    status="Success",
                    details="Seeded 600 baseline behavioral flow windows into SQLite",
                ),
            ]
            session.add_all(seed_logs)

        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# =============================================================================
# CRUD HELPERS
# =============================================================================
def get_all_flow_windows_df() -> pd.DataFrame:
    """Returns all stored behavioral flow windows as a pandas DataFrame."""
    session = SessionLocal()
    try:
        rows = session.query(FlowWindowRecord).order_by(FlowWindowRecord.id.asc()).all()
        if not rows:
            return pd.DataFrame()
        return pd.DataFrame([r.to_dict() for r in rows])
    finally:
        session.close()


def save_ingested_windows(
    window_dicts: List[Dict[str, Any]],
    session_meta: Dict[str, Any],
) -> None:
    """Persists newly analyzed PCAP flow windows and ingestion metadata into SQLite."""
    session = SessionLocal()
    try:
        # Remove existing records for same session_id if re-ingested
        sess_id = session_meta["session_id"]
        session.query(FlowWindowRecord).filter_by(session_id=sess_id).delete()
        session.query(IngestedSessionRecord).filter_by(session_id=sess_id).delete()

        for w in window_dicts:
            session.add(
                FlowWindowRecord(
                    session_id=str(w["session_id"]),
                    window_id=str(w["window_id"]),
                    window_idx=int(w["window_idx"]),
                    window_start_sec=int(w["window_start_sec"]),
                    source_file=str(w["source_file"]),
                    client_ip=str(w["client_ip"]),
                    true_class=str(w.get("class", w["predicted_class"])),
                    predicted_class=str(w["predicted_class"]),
                    prob_human=float(w["prob_human"]),
                    prob_bot=float(w["prob_bot"]),
                    prob_agent=float(w["prob_agent"]),
                    confidence=float(w["confidence"]),
                    is_uncertain=bool(w["is_uncertain"]),
                    num_flows=int(w["num_flows"]),
                    total_packets=int(w["total_packets"]),
                    total_bytes=int(w["total_bytes"]),
                    bytes_out=int(w["bytes_out"]),
                    bytes_in=int(w["bytes_in"]),
                    in_out_ratio=float(w["in_out_ratio"]),
                    mean_gap=float(w["mean_gap"]),
                    std_gap=float(w["std_gap"]),
                    min_gap=float(w["min_gap"]),
                    max_gap=float(w["max_gap"]),
                    timing_entropy=float(w["timing_entropy"]),
                    burstiness=float(w["burstiness"]),
                    mean_flow_duration_ms=float(w["mean_flow_duration_ms"]),
                    std_flow_duration_ms=float(w["std_flow_duration_ms"]),
                    concurrent_flows_max=int(w["concurrent_flows_max"]),
                    unique_dst_ips=int(w["unique_dst_ips"]),
                    mean_pkt_size=float(w["mean_pkt_size"]),
                    std_pkt_size=float(w["std_pkt_size"]),
                    pct_small_flows=float(w["pct_small_flows"]),
                    pct_large_flows=float(w["pct_large_flows"]),
                    pct_tcp=float(w["pct_tcp"]),
                    pct_udp=float(w["pct_udp"]),
                    pct_dns=float(w["pct_dns"]),
                    pct_quic=float(w["pct_quic"]),
                    pct_tls=float(w["pct_tls"]),
                    unique_sni=int(w["unique_sni"]),
                    pct_flows_with_sni=float(w["pct_flows_with_sni"]),
                    unique_ja3=int(w["unique_ja3"]),
                    top_ja3=str(w.get("top_ja3", "771,4865-4866-4867,0-23-65281,29-23-24,0")),
                    is_ingested=True,
                )
            )

        session.add(
            IngestedSessionRecord(
                session_id=sess_id,
                file_name=session_meta["file_name"],
                client_ip=session_meta["client_ip"],
                window_size_sec=int(session_meta.get("window_size_sec", 30)),
                min_flows_threshold=int(session_meta.get("min_flows_threshold", 2)),
                excluded_snis_json=json.dumps(session_meta.get("excluded_snis", [])),
                total_packets=int(session_meta.get("total_packets", 0)),
                total_bytes=int(session_meta.get("total_bytes", 0)),
                num_windows=int(session_meta.get("num_windows", len(window_dicts))),
                inferred_class=str(session_meta["inferred_class"]),
                confidence=float(session_meta["confidence"]),
                uploaded_by=str(session_meta.get("uploaded_by", "system")),
            )
        )
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_ingested_sessions() -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = session.query(IngestedSessionRecord).order_by(desc(IngestedSessionRecord.created_at)).all()
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def get_persistent_audit_logs(limit: int = 100) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = session.query(AuditLogRecord).order_by(desc(AuditLogRecord.id)).limit(limit).all()
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def append_audit_log(
    action: str,
    target: str,
    details: str = "",
    status: str = "Success",
    user: str = "System Operator",
    role: str = "System",
) -> Dict[str, Any]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    session = SessionLocal()
    try:
        rec = AuditLogRecord(
            timestamp=now_str,
            user=user,
            role=role,
            action=action,
            target=target,
            status=status,
            details=details,
        )
        session.add(rec)
        session.commit()
        session.refresh(rec)
        return rec.to_dict()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_setting(key: str, default: str = "") -> str:
    session = SessionLocal()
    try:
        rec = session.query(SocSettingRecord).filter_by(key=key).first()
        return rec.value if rec else default
    finally:
        session.close()


def set_setting(key: str, value: str, updated_by: str = "admin") -> None:
    session = SessionLocal()
    try:
        rec = session.query(SocSettingRecord).filter_by(key=key).first()
        if rec:
            rec.value = str(value)
            rec.updated_by = updated_by
            rec.updated_at = utcnow()
        else:
            session.add(SocSettingRecord(key=key, value=str(value), updated_by=updated_by))
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def register_model_version(
    version: str,
    algorithm: str,
    sessions_trained: int,
    windows_trained: int,
    accuracy: float,
    macro_f1: float,
    brier_score: float,
    latency_ms: float,
    artifact_path: str,
) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        session.query(ModelRegistryRecord).update({ModelRegistryRecord.is_active: False})
        existing = session.query(ModelRegistryRecord).filter_by(version=version).first()
        if existing:
            existing.algorithm = algorithm
            existing.sessions_trained = sessions_trained
            existing.windows_trained = windows_trained
            existing.accuracy = accuracy
            existing.macro_f1 = macro_f1
            existing.brier_score = brier_score
            existing.latency_ms = latency_ms
            existing.artifact_path = artifact_path
            existing.is_active = True
            existing.trained_at = utcnow()
            rec = existing
        else:
            rec = ModelRegistryRecord(
                version=version,
                algorithm=algorithm,
                sessions_trained=sessions_trained,
                windows_trained=windows_trained,
                accuracy=accuracy,
                macro_f1=macro_f1,
                brier_score=brier_score,
                latency_ms=latency_ms,
                artifact_path=artifact_path,
                is_active=True,
            )
            session.add(rec)
        session.commit()
        session.refresh(rec)
        set_setting("active_model_version", version, updated_by="ml_engine")
        return rec.to_dict()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_active_model_record() -> Optional[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rec = session.query(ModelRegistryRecord).filter_by(is_active=True).order_by(desc(ModelRegistryRecord.id)).first()
        return rec.to_dict() if rec else None
    finally:
        session.close()


def get_model_history() -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = session.query(ModelRegistryRecord).order_by(desc(ModelRegistryRecord.id)).all()
        return [r.to_dict() for r in rows]
    finally:
        session.close()


# =============================================================================
# REAL-TIME STATEFUL DPI & IDPS ORM MODELS
# =============================================================================
class RealtimeSessionRecord(Base):
    __tablename__ = "rt_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), unique=True, index=True, nullable=False)
    client_ip = Column(String(64), index=True, nullable=False)
    destination_ip = Column(String(64), default="")
    protocol = Column(String(32), default="TCP")
    state = Column(String(32), index=True, default="ACTIVE")
    predicted_class = Column(String(32), default="UNCERTAIN")
    classification_confidence = Column(Float, default=0.0)
    threat_severity = Column(String(16), default="NONE")
    threat_score = Column(Float, default=0.0)
    authorization_status = Column(String(32), default="UNKNOWN")
    current_enforcement_action = Column(String(32), default="ALLOW")
    blocking_reason = Column(Text, default="")
    flow_count = Column(Integer, default=0)
    total_packets = Column(Integer, default=0)
    forwarded_packets = Column(Integer, default=0)
    dropped_packets = Column(Integer, default=0)
    buffered_packets = Column(Integer, default=0)
    in_bytes = Column(Integer, default=0)
    out_bytes = Column(Integer, default=0)
    duration_sec = Column(Float, default=0.0)
    features_json = Column(Text, default="{}")
    evidence_json = Column(Text, default="{}")
    created_at = Column(Float, default=0.0)
    last_activity = Column(Float, default=0.0)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "state": self.state,
            "predicted_class": self.predicted_class,
            "classification_confidence": round(float(self.classification_confidence or 0.0), 4),
            "threat_severity": self.threat_severity,
            "threat_score": round(float(self.threat_score or 0.0), 4),
            "authorization_status": self.authorization_status,
            "current_enforcement_action": self.current_enforcement_action,
            "blocking_reason": self.blocking_reason,
            "flow_count": int(self.flow_count or 0),
            "total_packets": int(self.total_packets or 0),
            "forwarded_packets": int(self.forwarded_packets or 0),
            "dropped_packets": int(self.dropped_packets or 0),
            "buffered_packets": int(self.buffered_packets or 0),
            "in_bytes": int(self.in_bytes or 0),
            "out_bytes": int(self.out_bytes or 0),
            "duration_sec": round(float(self.duration_sec or 0.0), 2),
            "created_at": self.created_at,
            "last_activity": self.last_activity,
        }


class NetworkFlowRecord(Base):
    __tablename__ = "rt_flows"

    id = Column(Integer, primary_key=True, autoincrement=True)
    flow_id = Column(String(64), unique=True, index=True, nullable=False)
    session_id = Column(String(64), index=True, nullable=False)
    client_ip = Column(String(64), nullable=False)
    server_ip = Column(String(64), nullable=False)
    client_port = Column(Integer, default=0)
    server_port = Column(Integer, default=0)
    protocol = Column(String(16), default="TCP")
    sni = Column(String(255), default="")
    ja3 = Column(String(255), default="")
    state = Column(String(32), default="ACTIVE")
    packet_count = Column(Integer, default=0)
    forwarded_packets = Column(Integer, default=0)
    dropped_packets = Column(Integer, default=0)
    in_bytes = Column(Integer, default=0)
    out_bytes = Column(Integer, default=0)
    blocked_reason = Column(Text, default="")
    created_at = Column(Float, default=0.0)
    last_activity = Column(Float, default=0.0)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "server_ip": self.server_ip,
            "client_port": self.client_port,
            "server_port": self.server_port,
            "protocol": self.protocol,
            "sni": self.sni,
            "state": self.state,
            "packet_count": self.packet_count,
            "forwarded_packets": self.forwarded_packets,
            "dropped_packets": self.dropped_packets,
            "in_bytes": self.in_bytes,
            "out_bytes": self.out_bytes,
            "blocked_reason": self.blocked_reason,
        }


class PacketMetadataRecord(Base):
    __tablename__ = "rt_packet_metadata"

    id = Column(Integer, primary_key=True, autoincrement=True)
    observation_id = Column(String(64), unique=True, index=True, nullable=True)
    packet_id = Column(String(64), index=True, nullable=False)
    session_id = Column(String(64), index=True, default="")
    flow_id = Column(String(64), index=True, default="")
    timestamp = Column(Float, index=True, nullable=False)
    acquisition_source = Column(String(32), default="direct")
    operating_mode = Column(String(32), default="")
    raw_pcap_file = Column(String(255), default="")
    raw_pcap_offset = Column(Integer, default=0)
    raw_pcap_length = Column(Integer, default=0)
    src_ip = Column(String(64), index=True, nullable=False)
    dst_ip = Column(String(64), index=True, nullable=False)
    src_port = Column(Integer, default=0)
    dst_port = Column(Integer, default=0)
    protocol = Column(String(16), default="TCP")
    length = Column(Integer, default=0)
    direction = Column(String(16), default="OUTBOUND")
    tcp_flags = Column(String(32), default="")
    sni = Column(String(255), default="")
    is_encrypted = Column(Boolean, default=False)
    parsing_status = Column(String(32), default="PARSED")
    parsing_error = Column(Text, default="")
    initial_inspection_result = Column(String(32), default="PENDING")
    disposition = Column(String(32), index=True, default="OBSERVED")
    final_outcome = Column(String(32), index=True, default="OBSERVED")
    matched_rule_id = Column(String(64), default="")
    incident_id = Column(String(64), default="")
    disposition_reason = Column(Text, default="")
    enforcement_timestamp = Column(Float, nullable=True)
    processing_latency_ms = Column(Float, default=0.0)
    hold_duration_ms = Column(Float, default=0.0)
    real_enforcement_capable = Column(Boolean, default=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "observation_id": self.observation_id or self.packet_id,
            "packet_id": self.packet_id,
            "session_id": self.session_id,
            "flow_id": self.flow_id,
            "timestamp": self.timestamp,
            "acquisition_source": self.acquisition_source or "",
            "operating_mode": self.operating_mode or "",
            "raw_pcap_file": self.raw_pcap_file or "",
            "raw_pcap_offset": int(self.raw_pcap_offset or 0),
            "raw_pcap_length": int(self.raw_pcap_length or 0),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "direction": self.direction,
            "tcp_flags": self.tcp_flags,
            "sni": self.sni,
            "is_encrypted": bool(self.is_encrypted),
            "parsing_status": self.parsing_status or "PARSED",
            "parsing_error": self.parsing_error or "",
            "initial_inspection_result": self.initial_inspection_result or "",
            "disposition": self.disposition,
            "final_outcome": self.final_outcome or self.disposition,
            "matched_rule_id": self.matched_rule_id or "",
            "incident_id": self.incident_id or "",
            "disposition_reason": self.disposition_reason,
            "enforcement_timestamp": self.enforcement_timestamp,
            "processing_latency_ms": round(float(self.processing_latency_ms or 0.0), 4),
            "hold_duration_ms": round(float(self.hold_duration_ms or 0.0), 3),
            "real_enforcement_capable": bool(self.real_enforcement_capable),
        }


class PacketLifecycleRecord(Base):
    """Append-only packet state transition & enforcement history (never duplicates observations)."""

    __tablename__ = "rt_packet_lifecycle"

    id = Column(Integer, primary_key=True, autoincrement=True)
    observation_id = Column(String(64), index=True, nullable=False)
    packet_id = Column(String(64), index=True, default="")
    session_id = Column(String(64), index=True, default="")
    event_state = Column(String(32), index=True, nullable=False)
    timestamp = Column(Float, index=True, nullable=False)
    reason = Column(Text, default="")
    actor = Column(String(64), default="IDPSEngine")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "observation_id": self.observation_id,
            "packet_id": self.packet_id,
            "session_id": self.session_id,
            "event_state": self.event_state,
            "timestamp": self.timestamp,
            "reason": self.reason,
            "actor": self.actor,
        }


class ThreatIncidentRecord(Base):
    __tablename__ = "rt_threat_incidents"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String(64), unique=True, index=True, nullable=False)
    session_id = Column(String(64), index=True, default="")
    flow_id = Column(String(64), default="")
    client_ip = Column(String(64), default="")
    severity = Column(String(16), index=True, default="HIGH")
    title = Column(String(255), nullable=False)
    decision_source = Column(String(32), default="SIGNATURE")
    action_taken = Column(String(32), default="BLOCK_SESSION")
    reason = Column(Text, default="")
    evidence_json = Column(Text, default="[]")
    mitre_id = Column(String(32), default="")
    shap_summary_json = Column(Text, default="{}")
    status = Column(String(32), default="OPEN")
    created_at = Column(DateTime, default=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "session_id": self.session_id,
            "flow_id": self.flow_id,
            "client_ip": self.client_ip,
            "severity": self.severity,
            "title": self.title,
            "decision_source": self.decision_source,
            "action_taken": self.action_taken,
            "reason": self.reason,
            "evidence": json.loads(self.evidence_json or "[]"),
            "mitre_id": self.mitre_id,
            "shap_summary": json.loads(self.shap_summary_json or "{}"),
            "status": self.status,
            "created_at": self.created_at.strftime("%Y-%m-%d %H:%M:%S") if self.created_at else "",
        }


class SecurityRuleRecord(Base):
    __tablename__ = "rt_security_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(64), unique=True, index=True, nullable=False)
    name = Column(String(160), nullable=False)
    description = Column(Text, default="")
    conditions_json = Column(Text, nullable=False, default="{}")
    action = Column(String(32), nullable=False, default="BLOCK_SESSION")
    scope = Column(String(32), nullable=False, default="SESSION")
    priority = Column(Integer, nullable=False, default=100)
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(Float, nullable=False, default=0.0)
    expires_at = Column(Float, nullable=True)
    created_by = Column(String(120), default="admin")
    match_count = Column(Integer, default=0)
    last_triggered_at = Column(Float, nullable=True)
    block_duration_sec = Column(Integer, default=600)
    mitre_id = Column(String(32), default="")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "conditions": json.loads(self.conditions_json or "{}"),
            "action": self.action,
            "scope": self.scope,
            "priority": int(self.priority),
            "enabled": bool(self.enabled),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "created_by": self.created_by,
            "match_count": int(self.match_count or 0),
            "last_triggered_at": self.last_triggered_at,
            "block_duration_sec": int(self.block_duration_sec or 600),
            "mitre_id": self.mitre_id or "",
        }


class EnforcementDecisionRecord(Base):
    __tablename__ = "rt_enforcement_decisions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(Float, index=True, nullable=False)
    session_id = Column(String(64), index=True, default="")
    flow_id = Column(String(64), default="")
    packet_id = Column(String(64), default="")
    action = Column(String(32), index=True, nullable=False)
    scope = Column(String(32), nullable=False)
    severity = Column(String(16), default="NONE")
    confidence = Column(Float, default=0.0)
    origin_engine = Column(String(64), default="")
    decision_source = Column(String(32), default="")
    rule_id = Column(String(64), default="")
    mitre_id = Column(String(32), default="")
    reason = Column(Text, default="")
    evidence_json = Column(Text, default="[]")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "flow_id": self.flow_id,
            "packet_id": self.packet_id,
            "action": self.action,
            "scope": self.scope,
            "severity": self.severity,
            "confidence": round(float(self.confidence or 0.0), 4),
            "origin_engine": self.origin_engine,
            "decision_source": self.decision_source,
            "rule_id": self.rule_id,
            "mitre_id": self.mitre_id,
            "reason": self.reason,
            "evidence": json.loads(self.evidence_json or "[]"),
        }


class BlockedEntityRecord(Base):
    __tablename__ = "rt_blocked_entities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scope = Column(String(32), index=True, nullable=False)
    target_id = Column(String(128), index=True, nullable=False)
    reason = Column(Text, default="")
    severity = Column(String(16), default="HIGH")
    actor = Column(String(120), default="IDPSEngine")
    mitre_id = Column(String(32), default="")
    blocked_at = Column(Float, nullable=False)
    expires_at = Column(Float, nullable=True)
    active = Column(Boolean, default=True, index=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scope": self.scope,
            "target_id": self.target_id,
            "reason": self.reason,
            "severity": self.severity,
            "actor": self.actor,
            "mitre_id": self.mitre_id,
            "blocked_at": self.blocked_at,
            "expires_at": self.expires_at,
            "active": bool(self.active),
        }


class ModelPredictionRecord(Base):
    __tablename__ = "rt_model_predictions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(Float, index=True, nullable=False)
    session_id = Column(String(64), index=True, nullable=False)
    window_id = Column(String(96), default="")
    predicted_class = Column(String(32), nullable=False)
    prob_human = Column(Float, default=0.0)
    prob_bot = Column(Float, default=0.0)
    prob_agent = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    authorization_status = Column(String(32), default="UNKNOWN")
    threat_severity = Column(String(16), default="NONE")
    features_json = Column(Text, default="{}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "window_id": self.window_id,
            "predicted_class": self.predicted_class,
            "prob_human": round(float(self.prob_human or 0.0), 4),
            "prob_bot": round(float(self.prob_bot or 0.0), 4),
            "prob_agent": round(float(self.prob_agent or 0.0), 4),
            "confidence": round(float(self.confidence or 0.0), 4),
            "authorization_status": self.authorization_status,
            "threat_severity": self.threat_severity,
        }


# =============================================================================
# REAL-TIME IDPS DATABASE CRUD HELPERS
# =============================================================================
def list_security_rule_records() -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = (
            session.query(SecurityRuleRecord)
            .order_by(SecurityRuleRecord.priority.asc(), SecurityRuleRecord.id.asc())
            .all()
        )
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def upsert_security_rule_record(rule_dict: Dict[str, Any]) -> Dict[str, Any]:
    session = SessionLocal()
    try:
        rec = session.query(SecurityRuleRecord).filter_by(rule_id=rule_dict["rule_id"]).first()
        if rec is None:
            rec = SecurityRuleRecord(
                rule_id=rule_dict["rule_id"],
                name=rule_dict["name"],
                description=rule_dict.get("description", ""),
                conditions_json=json.dumps(rule_dict.get("conditions", {})),
                action=rule_dict.get("action", "BLOCK_SESSION"),
                scope=rule_dict.get("scope", "SESSION"),
                priority=int(rule_dict.get("priority", 100)),
                enabled=bool(rule_dict.get("enabled", True)),
                created_at=float(rule_dict.get("created_at", datetime.now().timestamp())),
                expires_at=rule_dict.get("expires_at"),
                created_by=rule_dict.get("created_by", "admin"),
                match_count=int(rule_dict.get("match_count", 0)),
                last_triggered_at=rule_dict.get("last_triggered_at"),
                block_duration_sec=int(rule_dict.get("block_duration_sec", 600)),
                mitre_id=rule_dict.get("mitre_id") or "",
            )
            session.add(rec)
        else:
            rec.name = rule_dict["name"]
            rec.description = rule_dict.get("description", rec.description)
            rec.conditions_json = json.dumps(rule_dict.get("conditions", {}))
            rec.action = rule_dict.get("action", rec.action)
            rec.scope = rule_dict.get("scope", rec.scope)
            rec.priority = int(rule_dict.get("priority", rec.priority))
            rec.enabled = bool(rule_dict.get("enabled", rec.enabled))
            rec.expires_at = rule_dict.get("expires_at")
            rec.block_duration_sec = int(rule_dict.get("block_duration_sec", rec.block_duration_sec))
            rec.mitre_id = rule_dict.get("mitre_id") or ""
            if "match_count" in rule_dict:
                rec.match_count = int(rule_dict["match_count"])
            if "last_triggered_at" in rule_dict:
                rec.last_triggered_at = rule_dict["last_triggered_at"]
        session.commit()
        session.refresh(rec)
        return rec.to_dict()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def delete_security_rule_record(rule_id: str) -> bool:
    session = SessionLocal()
    try:
        cnt = session.query(SecurityRuleRecord).filter_by(rule_id=rule_id).delete()
        session.commit()
        return cnt > 0
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_realtime_sessions_db(limit: int = 200) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = (
            session.query(RealtimeSessionRecord)
            .order_by(desc(RealtimeSessionRecord.last_activity))
            .limit(limit)
            .all()
        )
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def get_threat_incidents_db(limit: int = 100) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = (
            session.query(ThreatIncidentRecord)
            .order_by(desc(ThreatIncidentRecord.id))
            .limit(limit)
            .all()
        )
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def get_enforcement_decisions_db(session_id: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        q = session.query(EnforcementDecisionRecord)
        if session_id:
            q = q.filter_by(session_id=session_id)
        rows = q.order_by(desc(EnforcementDecisionRecord.id)).limit(limit).all()
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def get_packet_metadata_db(
    session_id: Optional[str] = None,
    flow_id: Optional[str] = None,
    disposition: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    matched_rule_id: Optional[str] = None,
    parsing_status: Optional[str] = None,
    limit: int = 200,
) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        q = session.query(PacketMetadataRecord)
        if session_id:
            q = q.filter_by(session_id=session_id)
        if flow_id:
            q = q.filter_by(flow_id=flow_id)
        if disposition:
            q = q.filter(PacketMetadataRecord.final_outcome == disposition.upper())
        if src_ip:
            q = q.filter(PacketMetadataRecord.src_ip.contains(src_ip))
        if dst_ip:
            q = q.filter(PacketMetadataRecord.dst_ip.contains(dst_ip))
        if protocol and protocol.upper() != "ALL":
            q = q.filter(PacketMetadataRecord.protocol == protocol.upper())
        if matched_rule_id:
            q = q.filter(PacketMetadataRecord.matched_rule_id == matched_rule_id)
        if parsing_status and parsing_status.upper() != "ALL":
            q = q.filter(PacketMetadataRecord.parsing_status == parsing_status.upper())
        rows = q.order_by(desc(PacketMetadataRecord.id)).limit(limit).all()
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def get_packet_lifecycle_db(observation_id: str) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        rows = (
            session.query(PacketLifecycleRecord)
            .filter_by(observation_id=observation_id)
            .order_by(PacketLifecycleRecord.id.asc())
            .all()
        )
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def ensure_rt_schema_migrations(db_engine=None) -> None:
    """Safely adds any newly introduced columns to existing SQLite tables without dropping data."""
    target_engine = db_engine or engine
    Base.metadata.create_all(bind=target_engine)
    needed_cols = [
        ("observation_id", "VARCHAR(64)"),
        ("acquisition_source", "VARCHAR(32) DEFAULT 'direct'"),
        ("operating_mode", "VARCHAR(32) DEFAULT ''"),
        ("raw_pcap_file", "VARCHAR(255) DEFAULT ''"),
        ("raw_pcap_offset", "INTEGER DEFAULT 0"),
        ("raw_pcap_length", "INTEGER DEFAULT 0"),
        ("parsing_status", "VARCHAR(32) DEFAULT 'PARSED'"),
        ("parsing_error", "TEXT DEFAULT ''"),
        ("initial_inspection_result", "VARCHAR(32) DEFAULT 'PENDING'"),
        ("final_outcome", "VARCHAR(32) DEFAULT 'OBSERVED'"),
        ("matched_rule_id", "VARCHAR(64) DEFAULT ''"),
        ("incident_id", "VARCHAR(64) DEFAULT ''"),
        ("enforcement_timestamp", "FLOAT"),
        ("processing_latency_ms", "FLOAT DEFAULT 0.0"),
        ("hold_duration_ms", "FLOAT DEFAULT 0.0"),
        ("real_enforcement_capable", "BOOLEAN DEFAULT 0"),
    ]
    with target_engine.begin() as conn:
        existing = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(rt_packet_metadata)").fetchall()}
        for col_name, col_def in needed_cols:
            if col_name not in existing:
                conn.exec_driver_sql(f"ALTER TABLE rt_packet_metadata ADD COLUMN {col_name} {col_def}")


def get_blocked_entities_db(active_only: bool = True, limit: int = 200) -> List[Dict[str, Any]]:
    session = SessionLocal()
    try:
        q = session.query(BlockedEntityRecord)
        if active_only:
            q = q.filter_by(active=True)
        rows = q.order_by(desc(BlockedEntityRecord.id)).limit(limit).all()
        return [r.to_dict() for r in rows]
    finally:
        session.close()


def prune_packet_metadata_retention(max_rows: int = 50000) -> int:
    """Enforces storage retention cap on rt_packet_metadata table."""
    session = SessionLocal()
    try:
        total = session.query(PacketMetadataRecord).count()
        if total <= max_rows:
            return 0
        excess = total - max_rows
        subq = (
            session.query(PacketMetadataRecord.id)
            .order_by(PacketMetadataRecord.id.asc())
            .limit(excess)
            .all()
        )
        ids = [r[0] for r in subq]
        if not ids:
            return 0
        deleted = session.query(PacketMetadataRecord).filter(PacketMetadataRecord.id.in_(ids)).delete(synchronize_session=False)
        session.commit()
        return int(deleted)
    except Exception:
        session.rollback()
        return 0
    finally:
        session.close()


# Auto-initialize tables and non-destructive schema migrations on module import
init_backend_db()
ensure_rt_schema_migrations()

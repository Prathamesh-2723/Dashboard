"""
backend/schemas.py
=============================================================================
Pydantic v2 Request & Response Models for the Explainable AI SOC REST API.
=============================================================================
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=6, max_length=128)
    name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=120)
    role: str = Field(default="analyst")
    justification: str = Field(default="")


class RAGQueryRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)
    session_context: Optional[str] = None


class EvasionSimulationRequest(BaseModel):
    jitter_strength: float = Field(default=0.35, ge=0.0, le=1.0)
    header_shuffle: bool = Field(default=True)
    shap_guided: float = Field(default=0.40, ge=0.0, le=1.0)


class SettingsUpdateRequest(BaseModel):
    uncertainty_threshold: Optional[float] = Field(default=None, ge=0.50, le=0.95)
    privacy_masking_enabled: Optional[bool] = None


class ReferencePCAPAnalyzeRequest(BaseModel):
    file_name: str = Field(..., description="Reference PCAP filename from /api/v1/pcap/references")
    window_size: int = Field(default=30, ge=5, le=120)
    min_flows: int = Field(default=1, ge=1, le=20)
    exclude_snis: List[str] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: str
    database: str
    model_version: str
    model_algorithm: str
    windows_stored: int
    sessions_stored: int
    rag_documents: int
    reference_pcaps: int


class SecurityRuleRequest(BaseModel):
    rule_id: Optional[str] = None
    name: str = Field(..., min_length=2, max_length=160)
    description: str = Field(default="")
    conditions: Dict[str, Any] = Field(default_factory=dict)
    action: str = Field(default="BLOCK_SESSION")
    scope: str = Field(default="SESSION")
    priority: int = Field(default=100, ge=1, le=10000)
    enabled: bool = Field(default=True)
    expires_at: Optional[float] = None
    block_duration_sec: int = Field(default=600, ge=0, le=86400 * 7)
    mitre_id: Optional[str] = None


class ManualEnforcementRequest(BaseModel):
    reason: str = Field(default="Manual SOC analyst enforcement action", min_length=2, max_length=500)
    duration_sec: int = Field(default=600, ge=0, le=86400 * 7)


class ReplayStartRequest(BaseModel):
    file_name: str = Field(..., description="Reference PCAP filename")
    speed_multiplier: float = Field(default=20.0, ge=0.0, le=1000.0)
    loop: bool = Field(default=False)
    inline_enforcement: bool = Field(default=True)


class AutomationPolicyRequest(BaseModel):
    human_action: str = Field(default="ALLOW")
    unauthorized_bot_action: str = Field(default="BLOCK_SESSION")
    authorized_bot_action: str = Field(default="ALLOW")
    unauthorized_agent_action: str = Field(default="BLOCK_SESSION")
    authorized_agent_action: str = Field(default="ALLOW")
    uncertain_action: str = Field(default="ESCALATE_FOR_REVIEW")
    min_confidence_for_enforcement: float = Field(default=0.72, ge=0.50, le=0.99)
    uncertainty_threshold: float = Field(default=0.65, ge=0.50, le=0.95)
    authorized_bot_ips: List[str] = Field(default_factory=list)
    authorized_agent_ips: List[str] = Field(default_factory=list)
    authorized_snis: List[str] = Field(default_factory=list)
    authorized_ja3s: List[str] = Field(default_factory=list)
    block_duration_sec: int = Field(default=600, ge=10, le=86400 * 7)


class BufferConfigRequest(BaseModel):
    max_packets_per_session: int = Field(default=256, ge=8, le=10000)
    max_bytes_per_session: int = Field(default=2 * 1024 * 1024, ge=4096, le=64 * 1024 * 1024)
    max_total_buffer_bytes: int = Field(default=32 * 1024 * 1024, ge=65536, le=512 * 1024 * 1024)
    max_simultaneously_held_sessions: int = Field(default=64, ge=1, le=2048)
    max_hold_duration_sec: float = Field(default=5.0, ge=0.2, le=60.0)
    max_analysis_duration_sec: float = Field(default=3.0, ge=0.1, le=30.0)
    session_inactivity_timeout_sec: float = Field(default=120.0, ge=10.0, le=3600.0)
    monitored_duration_sec: float = Field(default=60.0, ge=5.0, le=3600.0)
    timeout_failure_policy: str = Field(default="FAIL_CLOSED")
    overflow_failure_policy: str = Field(default="FAIL_CLOSED")
    engine_unavailable_policy: str = Field(default="FAIL_OPEN")

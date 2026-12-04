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

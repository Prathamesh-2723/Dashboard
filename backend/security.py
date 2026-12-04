"""
backend/security.py
=============================================================================
Stateless HMAC-SHA256 Signed Bearer Tokens & FastAPI RBAC Dependencies.
Zero external JWT library dependencies; integrates directly with auth_db.py.
=============================================================================
"""

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.database import get_setting

# Load secret from environment or deterministic offline local key
TOKEN_SECRET = os.environ.get("SOC_API_SECRET", "offline-soc-xai-secret-key-2026-hmac256").encode("utf-8")
TOKEN_TTL_SECONDS = 8 * 3600  # 8-hour SOC shift token

bearer_scheme = HTTPBearer(auto_error=False)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def create_access_token(user_dict: Dict[str, Any], ttl_seconds: int = TOKEN_TTL_SECONDS) -> str:
    """Generates a signed HMAC-SHA256 JWT token carrying username, role, and name claims."""
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    now = int(time.time())
    payload_obj = {
        "sub": user_dict["username"],
        "role": user_dict["role"],
        "name": user_dict.get("name", user_dict["username"]),
        "iat": now,
        "exp": now + ttl_seconds,
    }
    payload = _b64url_encode(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64url_encode(hmac.new(TOKEN_SECRET, signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def decode_access_token(token: str) -> Dict[str, Any]:
    """Verifies HMAC-SHA256 signature and expiration of a bearer token."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed token")
        header, payload, sig = parts
        signing_input = f"{header}.{payload}".encode("ascii")
        expected_sig = _b64url_encode(hmac.new(TOKEN_SECRET, signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected_sig):
            raise ValueError("Invalid token signature")
        data = json.loads(_b64url_decode(payload).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            raise ValueError("Token expired")
        return data
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        )


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, Any]:
    """FastAPI dependency enforcing valid Bearer authentication."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide Bearer token via /api/v1/auth/login.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return decode_access_token(credentials.credentials)


async def require_admin(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """FastAPI dependency enforcing Admin (Level-5) RBAC clearance."""
    if str(current_user.get("role", "")).lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin (Security Lead) clearance required for this endpoint.",
        )
    return current_user


def mask_ip_for_role(ip: str, role: str) -> str:
    """Applies GDPR/SOC PII IP masking for Analyst tier when enabled in soc_settings."""
    masking_on = get_setting("privacy_masking_enabled", "true").lower() == "true"
    if str(role).lower() in ("analyst", "user") and masking_on:
        parts = str(ip).split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.***"
        return "***.***.***.***"
    return str(ip)

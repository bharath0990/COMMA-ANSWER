import uuid
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class ChallengeIssueRequest(BaseModel):
    purpose: Literal["activate", "verify", "refresh", "deactivate"]
    key_id: Optional[str] = Field(default=None, min_length=8, max_length=16)
    license_id: Optional[uuid.UUID] = None


class ChallengeIssueResponse(BaseModel):
    nonce: str
    purpose: str
    expires_at: datetime
    canonical_prefix: str = "CA-POP-V1"


class PublicSigningKeyItem(BaseModel):
    kid: str
    algorithm: str
    status: str
    public_key_pem: str
    activated_at: datetime


class PublicKeysResponse(BaseModel):
    keys: list[PublicSigningKeyItem]
    key_manifest_token: Optional[str] = None

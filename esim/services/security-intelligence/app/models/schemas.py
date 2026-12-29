from typing import Optional
from pydantic import BaseModel, Field

class ThreatCheckRequest(BaseModel):
    ip: str
    user_id: Optional[str] = None

class DeviceCheckRequest(BaseModel):
    user_id: str; user_agent: str; ip: str
    accept_language: str = "fr-TN"
    extra_headers: Optional[dict] = None

class BehaviourRequest(BaseModel):
    user_id: str; action_type: str; ip: str; country: str = "TN"

class FullEnrichmentRequest(BaseModel):
    user_id: str; ip: str
    user_agent: str = "Unknown"
    action_type: str = "UNKNOWN"
    country: str = "TN"
    accept_language: str = "fr-TN"

class FullEnrichmentResponse(BaseModel):
    user_id: str; total_penalty: float
    threat_intel: dict; device: dict; behaviour: dict
    decision: str; factors: list

class DIDGenerateRequest(BaseModel):
    user_id: str

class DIDRegisterRequest(BaseModel):
    user_id: str; did: str; public_key_hex: str

class DIDAuthRequest(BaseModel):
    user_id: str; did: str; signed_challenge: str; challenge: str

class VCIssueRequest(BaseModel):
    issuer_did: str; issuer_private_key_hex: str
    subject_did: str; claims: dict
    validity_hours: Optional[int] = 24

class VCVerifyRequest(BaseModel):
    credential: dict

class ZKPStartRequest(BaseModel):
    user_id: str; public_key_hex: str
    message: Optional[str] = None

class ZKPProofRequest(BaseModel):
    user_id: str; challenge_id: str
    response_s: str; commitment_R: str

class KeycloakUserRequest(BaseModel):
    user_id: str; email: str
    phone: Optional[str] = None
    kyc_level: int = 1
    risk_tier: str = "standard"
    country: str = "TN"

class ABACCheckRequest(BaseModel):
    user_claims: dict; action: str

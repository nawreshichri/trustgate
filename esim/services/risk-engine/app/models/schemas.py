"""
Schémas Pydantic — Central Risk Engine v3 + ML Optimal

Logique AuthMethod :
  KEY      → clé cryptographique (DID, FIDO2, certificat) — confiance HAUTE
             TOR/VPN → STEP_UP_ADVANCED + ZKP seul
             Cumul signaux → STEP_UP_ADVANCED (jamais BLOCKED)

  PASSWORD → login + mot de passe — confiance STANDARD
             TOR/VPN → STEP_UP_ADVANCED + MFA + FaceID
             Cumul signaux → BLOCKED
"""

import uuid
from enum import Enum
from typing import Optional, List, Dict

from pydantic import BaseModel, Field, field_validator


# ═══════════════════════════════════════════════════════════════════════════
# ENUMS
# ═══════════════════════════════════════════════════════════════════════════

class ActionType(str, Enum):
    READ_CONTRACT = "READ_CONTRACT"   # seuil ~0.30
    BUY_ESIM      = "BUY_ESIM"        # seuil ~0.65
    MIGRATION_SIM = "MIGRATION_SIM"   # seuil ~0.70
    SIGN_CONTRACT = "SIGN_CONTRACT"   # seuil ~0.85


class AuthMethod(str, Enum):
    KEY      = "KEY"      # Clé crypto (DID:key, FIDO2...) → confiance élevée
    PASSWORD = "PASSWORD" # Authentification classique → confiance standard


class RiskDecision(str, Enum):
    APPROVED         = "APPROVED"
    STEP_UP          = "STEP_UP"
    STEP_UP_ADVANCED = "STEP_UP_ADVANCED"
    INTERRUPTED      = "INTERRUPTED"
    BLOCKED          = "BLOCKED"


class RiskLevel(str, Enum):
    LOW      = "LOW"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"


class StepUpMethod(str, Enum):
    MFA            = "MFA"
    EMAIL_OTP      = "EMAIL_OTP"
    FACIAL_RECOG   = "FACIAL_RECOG"
    LIVENESS_CHECK = "LIVENESS_CHECK"
    ZKP            = "ZKP"


# ═══════════════════════════════════════════════════════════════════════════
# MODÈLES D'ENTRÉE
# ═══════════════════════════════════════════════════════════════════════════

class UserIdentity(BaseModel):
    user_id: str
    account_age_days: int = Field(..., ge=0)
    kyc_verified: bool
    previous_violations: int = Field(default=0, ge=0)


class AuthContext(BaseModel):
    method: AuthMethod
    key_id: Optional[str] = Field(default=None, description="Identifiant de la clé crypto si method=KEY")


class BiometricData(BaseModel):
    score: float = Field(..., ge=0.0, le=1.0)
    liveness_passed: bool
    challenge_type: str = Field(..., description="BLINK | ROTATE_HEAD | NONE")


class DeviceContext(BaseModel):
    device_fingerprint: str = Field(..., min_length=8)
    ip_address: str
    country_code: str = Field(..., min_length=2, max_length=3)
    is_vpn: bool = False
    is_tor: bool = False
    known_device: bool


class UserHistory(BaseModel):
    failed_attempts_last_24h: int = Field(default=0, ge=0)
    successful_transactions_total: int = Field(default=0, ge=0)
    last_action_country: Optional[str] = None
    impossible_travel_detected: bool = False


class RiskEvaluationRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    calling_service: str
    action_type: ActionType
    identity: UserIdentity
    auth: AuthContext
    biometric: Optional[BiometricData] = None
    device: DeviceContext
    history: UserHistory

    @field_validator("calling_service")
    @classmethod
    def service_not_empty(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("calling_service ne peut pas être vide")
        return v.strip()


# ═══════════════════════════════════════════════════════════════════════════
# MODÈLES DE SORTIE
# ═══════════════════════════════════════════════════════════════════════════

class RiskFactor(BaseModel):
    factor: str
    penalty: float
    description: str


class StepUpRequirements(BaseModel):
    methods: List[StepUpMethod]
    reason: str
    timeout_seconds: int = 300
    zkp_challenge_endpoint: Optional[str] = None
    facial_recog_endpoint: Optional[str] = None


class BlockInfo(BaseModel):
    blocked_until: str
    ttl_seconds: int
    required_verifications: List[str]
    unblock_endpoint: str


class MLContribution(BaseModel):
    """Contribution du modèle Machine Learning (anomalies par rapport aux habitudes personnelles)"""
    weight: float = Field(..., description="Poids actuel du ML (0.0 → 0.30)")
    s_ml: float = Field(..., description="Score ML combiné (0.60×S_IF global + 0.40×S_user)")
    s_if: float = Field(..., description="Score Isolation Forest global")
    s_user: float = Field(..., description="Score profil utilisateur individuel (habitudes personnelles)")


class RiskEvaluationResponse(BaseModel):
    request_id: str
    user_id: str
    action_type: ActionType
    auth_method: AuthMethod
    risk_score: float = Field(..., ge=0.0, le=1.0)
    risk_level: RiskLevel
    decision: RiskDecision
    threshold_used: float
    factors: List[RiskFactor]
    decision_reason: str
    step_up_requirements: Optional[StepUpRequirements] = None
    block_info: Optional[BlockInfo] = None
    evaluated_at: str

    # Contribution ML — Valeur ajoutée du système
    ml_contribution: Optional[MLContribution] = Field(
        default=None,
        description="Détails de la contribution du ML (détection d'anomalies comportementales personnelles)"
    )


# ═══════════════════════════════════════════════════════════════════════════
# DÉBLOCAGE
# ═══════════════════════════════════════════════════════════════════════════

class UnblockRequest(BaseModel):
    user_id: str
    face_id_score: float = Field(..., ge=0.0, le=1.0)
    liveness_passed: bool
    mfa_verified: bool
    calling_service: str


class UnblockResponse(BaseModel):
    user_id: str
    unblocked: bool
    reason: str
    unblocked_at: Optional[str] = None
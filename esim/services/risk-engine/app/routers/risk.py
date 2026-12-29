"""
Routeur principal du Central Risk Engine v3.

Endpoints :
  POST /v1/risk/evaluate      — Évaluer le risque (avec auth KEY ou PASSWORD)
  POST /v1/risk/unblock       — Débloquer un compte (FaceID + MFA)
  POST /v1/risk/revoke-token  — Révoquer un JWT compromis
  GET  /v1/risk/health        — Health check
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.core.config import get_settings
from app.core.logging import get_logger
from app.middleware.auth import revoke_jwt, verify_service_token
from app.models.schemas import (
    AuthMethod,
    RiskEvaluationRequest,
    RiskEvaluationResponse,
    UnblockRequest,
    UnblockResponse,
)
from app.services.account_manager import is_account_blocked, unblock_account
from app.services.risk_engine import evaluate

settings = get_settings()
logger   = get_logger("risk-router")
limiter  = Limiter(key_func=get_remote_address)

router = APIRouter(prefix="/v1/risk", tags=["Risk Engine"])


# ═══════════════════════════════════════════════════════════════════════════
# POST /v1/risk/evaluate
# ═══════════════════════════════════════════════════════════════════════════

EVALUATE_DESCRIPTION = """
Évalue le risque d'une action critique eSIM selon l'architecture **Zero Trust v3**.

### Nouvelle logique : AuthMethod KEY vs PASSWORD

Le champ `auth.method` change entièrement le comportement du Risk Engine :

| Contexte        | AUTH = KEY                        | AUTH = PASSWORD             |
|-----------------|-----------------------------------|-----------------------------|
| TOR / VPN       | `STEP_UP_ADVANCED` → **ZKP seul** | `STEP_UP_ADVANCED` → **MFA + FaceID** |
| Cumul signaux   | `STEP_UP_ADVANCED` → ZKP          | **BLOCKED**                 |
| Score HIGH      | `INTERRUPTED`                     | `INTERRUPTED`               |
| Score > seuil   | `STEP_UP` (MFA + OTP)             | `STEP_UP` (MFA + OTP)       |
| Score OK        | `APPROVED`                        | `APPROVED`                  |

### Règles de cumul déclenchantes (PASSWORD → BLOCKED | KEY → STEP_UP_ADVANCED)
1. Liveness échoué + action critique
2. Biométrie absente + action critique
3. Impossible travel + score élevé
4. KYC absent + compte < 7j + action critique
5. Score CRITICAL (≥ 0.80) + ≥ 3 facteurs
6. TOR + ≥ 2 signaux graves

### Seuils par action

| Action | Seuil | Biométrie |
|--------|-------|-----------|
| `READ_CONTRACT` | 0.30 | ❌ |
| `BUY_ESIM` | 0.65 | ✅ |
| `MIGRATION_SIM` | 0.70 | ✅ |
| `SIGN_CONTRACT` | 0.85 | ✅ |

> **Mode development** : authentification JWT désactivée pour les tests Swagger.
"""

EVALUATE_RESPONSES = {
    200: {
        "description": "Évaluation réussie",
        "content": {
            "application/json": {
                "examples": {
                    "approved": {
                        "summary": "✅ APPROVED — Utilisateur légitime",
                        "value": {
                            "request_id": "d04c5812-b5f0-415f-ae2a-228f0398137e",
                            "user_id": "usr_001",
                            "action_type": "SIGN_CONTRACT",
                            "auth_method": "PASSWORD",
                            "risk_score": 0.0,
                            "risk_level": "LOW",
                            "decision": "APPROVED",
                            "threshold_used": 0.85,
                            "factors": [],
                            "decision_reason": "Score 0.0 ≤ seuil autorisé (0.85)",
                            "step_up_requirements": None,
                            "block_info": None,
                            "evaluated_at": "2026-03-30T00:00:00+00:00"
                        }
                    },
                    "step_up_advanced_key": {
                        "summary": "🔐 STEP_UP_ADVANCED — TOR + AUTH=KEY → ZKP seul",
                        "value": {
                            "request_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                            "user_id": "usr_key_001",
                            "action_type": "SIGN_CONTRACT",
                            "auth_method": "KEY",
                            "risk_score": 0.35,
                            "risk_level": "MEDIUM",
                            "decision": "STEP_UP_ADVANCED",
                            "threshold_used": 0.85,
                            "factors": [
                                {"factor": "TOR_DETECTED", "penalty": 0.20, "description": "Réseau TOR"},
                                {"factor": "UNKNOWN_DEVICE", "penalty": 0.15, "description": "Device inconnu"}
                            ],
                            "decision_reason": "TOR détecté [auth=KEY] → vérification avancée : ZKP",
                            "step_up_requirements": {
                                "methods": ["ZKP"],
                                "reason": "Réseau TOR/VPN — ZKP Schnorr P-256 requis",
                                "timeout_seconds": 300,
                                "zkp_challenge_endpoint": "POST /v1/zkp/challenge",
                                "facial_recog_endpoint": None
                            },
                            "block_info": None,
                            "evaluated_at": "2026-03-30T00:00:00+00:00"
                        }
                    },
                    "step_up_advanced_password": {
                        "summary": "🔐 STEP_UP_ADVANCED — TOR + AUTH=PASSWORD → MFA + FaceID",
                        "value": {
                            "request_id": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                            "user_id": "usr_pwd_001",
                            "action_type": "READ_CONTRACT",
                            "auth_method": "PASSWORD",
                            "risk_score": 0.35,
                            "risk_level": "MEDIUM",
                            "decision": "STEP_UP_ADVANCED",
                            "threshold_used": 0.30,
                            "factors": [
                                {"factor": "TOR_DETECTED", "penalty": 0.20, "description": "Réseau TOR"},
                                {"factor": "UNKNOWN_DEVICE", "penalty": 0.15, "description": "Device inconnu"}
                            ],
                            "decision_reason": "TOR détecté [auth=PASSWORD] → MFA + FACIAL_RECOG + LIVENESS_CHECK",
                            "step_up_requirements": {
                                "methods": ["MFA", "FACIAL_RECOG", "LIVENESS_CHECK"],
                                "reason": "Réseau TOR — MFA + reconnaissance faciale + liveness requis",
                                "timeout_seconds": 300,
                                "zkp_challenge_endpoint": None,
                                "facial_recog_endpoint": "POST /v1/biometric/challenge"
                            },
                            "block_info": None,
                            "evaluated_at": "2026-03-30T00:00:00+00:00"
                        }
                    },
                    "blocked": {
                        "summary": "🔴 BLOCKED — Cumul signaux + PASSWORD",
                        "value": {
                            "request_id": "f9e8d7c6-b5a4-3210-fedc-ba9876543210",
                            "user_id": "atk_001",
                            "action_type": "SIGN_CONTRACT",
                            "auth_method": "PASSWORD",
                            "risk_score": 0.95,
                            "risk_level": "CRITICAL",
                            "decision": "BLOCKED",
                            "threshold_used": 0.85,
                            "factors": [
                                {"factor": "KYC_NOT_VERIFIED", "penalty": 0.30, "description": "KYC absent"},
                                {"factor": "ACCOUNT_TOO_NEW", "penalty": 0.20, "description": "Compte < 7j"},
                                {"factor": "LIVENESS_FAILED", "penalty": 0.45, "description": "Liveness échoué"}
                            ],
                            "decision_reason": "[PASSWORD] Liveness échoué sur action critique — compte bloqué 24h",
                            "step_up_requirements": None,
                            "block_info": {
                                "blocked_until": "2026-03-31T00:00:00+00:00",
                                "ttl_seconds": 86400,
                                "required_verifications": ["FACEID", "MFA"],
                                "unblock_endpoint": "POST /v1/risk/unblock"
                            },
                            "evaluated_at": "2026-03-30T00:00:00+00:00"
                        }
                    }
                }
            }
        }
    },
    401: {"description": "Token JWT invalide ou expiré"},
    403: {"description": "Service non autorisé"},
    422: {"description": "Données invalides — vérifier le format du payload"},
    429: {"description": "Trop de requêtes — limite : 60/minute"},
}


@router.post(
    "/evaluate",
    response_model=RiskEvaluationResponse,
    summary="Évaluer le risque d'une action critique eSIM (v3 — KEY vs PASSWORD)",
    description=EVALUATE_DESCRIPTION,
    responses=EVALUATE_RESPONSES,
)
@limiter.limit("60/minute")
async def evaluate_endpoint(
    request: Request,
    payload: RiskEvaluationRequest,
    token_claims: dict = Depends(verify_service_token),
):
    if payload.calling_service != token_claims.get("sub"):
        logger.warning(
            "service_id_mismatch",
            body_service=payload.calling_service,
            jwt_subject=token_claims.get("sub"),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="calling_service dans le body ne correspond pas au subject JWT",
        )
    return await evaluate(payload)


# ═══════════════════════════════════════════════════════════════════════════
# POST /v1/risk/unblock
# ═══════════════════════════════════════════════════════════════════════════

@router.post(
    "/unblock",
    response_model=UnblockResponse,
    summary="Débloquer un compte (FaceID + Liveness + MFA)",
    description="""
Débloque un compte ayant reçu une décision **BLOCKED**.

### Conditions obligatoires (les 3 simultanément)
| Critère | Valeur requise |
|---------|----------------|
| Score FaceID | ≥ 0.90 |
| Liveness anti-spoofing | `true` |
| MFA validé | `true` |
""",
)
@limiter.limit("10/minute")
async def unblock_endpoint(
    request: Request,
    payload: UnblockRequest,
    token_claims: dict = Depends(verify_service_token),
):
    now_iso = datetime.now(timezone.utc).isoformat()

    if not await is_account_blocked(payload.user_id):
        return UnblockResponse(
            user_id=payload.user_id,
            unblocked=False,
            reason="Ce compte n'est pas bloqué",
        )

    errors: list[str] = []
    if payload.face_id_score < settings.biometric_min_score:
        errors.append(
            f"Score FaceID insuffisant : {payload.face_id_score:.2f} "
            f"(minimum requis : {settings.biometric_min_score})"
        )
    if not payload.liveness_passed:
        errors.append("Challenge liveness anti-spoofing échoué")
    if not payload.mfa_verified:
        errors.append("MFA non validé")

    if errors:
        logger.warning("unblock_refused", user_id=payload.user_id, reasons=errors)
        return UnblockResponse(
            user_id=payload.user_id,
            unblocked=False,
            reason=" | ".join(errors),
        )

    await unblock_account(payload.user_id, unblocked_by=token_claims.get("sub", "unknown"))
    return UnblockResponse(
        user_id=payload.user_id,
        unblocked=True,
        reason="Compte débloqué — FaceID + Liveness + MFA validés avec succès",
        unblocked_at=now_iso,
    )


# ═══════════════════════════════════════════════════════════════════════════
# POST /v1/risk/revoke-token
# ═══════════════════════════════════════════════════════════════════════════

@router.post(
    "/revoke-token",
    summary="Révoquer un JWT compromis",
    description="""
Blackliste immédiatement un token JWT via son **JTI** (JWT ID unique).

Utiliser en cas de token intercepté, déconnexion forcée, ou rotation d'urgence.
""",
    status_code=status.HTTP_200_OK,
)
@limiter.limit("20/minute")
async def revoke_token_endpoint(
    request: Request,
    jti: str,
    ttl: int = 3600,
    token_claims: dict = Depends(verify_service_token),
):
    await revoke_jwt(jti, ttl)
    logger.info("token_manually_revoked", jti=jti, revoked_by=token_claims.get("sub"))
    return {"detail": f"Token {jti} révoqué pour {ttl}s"}


# ═══════════════════════════════════════════════════════════════════════════
# GET /v1/risk/health
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/health", summary="Health check")
async def health():
    return {
        "status":  "ok",
        "service": "central-risk-engine",
        "version": "3.0.0",
        "auth_methods": ["KEY", "PASSWORD"],
        "decisions": ["APPROVED", "STEP_UP", "STEP_UP_ADVANCED", "INTERRUPTED", "BLOCKED"],
    }
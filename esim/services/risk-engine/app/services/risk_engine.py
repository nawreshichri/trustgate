"""
Risk Engine v3 + ML Optimal — Orchestrateur Zero Trust.

Le ML détecte les anomalies par rapport aux habitudes personnelles de l'utilisateur
sans dupliquer les règles métier.
Formule finale : S_total = 0.70×S_reg + weight_ml×S_ML + bonus_auth
"""

import asyncio
from datetime import datetime, timezone

from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.schemas import (
    ActionType,
    AuthMethod,
    BlockInfo,
    RiskDecision,
    RiskEvaluationRequest,
    RiskEvaluationResponse,
    RiskLevel,
    StepUpMethod,
    StepUpRequirements,
)
from app.services.account_manager import block_account, is_account_blocked
from app.services.email_notifier import send_security_alert
from app.services.scoring import (          # ← Import du scoring avec ML
    CRITICAL_ACTIONS,
    HIGH_RISK_ACTIONS,
    ScoringContext,
    score_biometric,
    score_device,
    score_history,
    score_identity,
    ml_scorer,
    record_approved_event,
)

settings = get_settings()
logger = get_logger("risk-engine")

STEP_UP_BAND = 0.08

ACTION_THRESHOLDS: dict[ActionType, float] = {
    ActionType.READ_CONTRACT: settings.threshold_read,
    ActionType.BUY_ESIM:      settings.threshold_buy_esim,
    ActionType.MIGRATION_SIM: settings.threshold_migration,
    ActionType.SIGN_CONTRACT: settings.threshold_signature,
}

_GRAVE_SIGNALS = frozenset({
    "KYC_NOT_VERIFIED", "LIVENESS_FAILED", "BIOMETRIC_MISSING",
    "IMPOSSIBLE_TRAVEL", "HIGH_FAILURE_RATE",
})


def _compute_risk_level(score: float) -> RiskLevel:
    if score < 0.30: return RiskLevel.LOW
    if score < 0.55: return RiskLevel.MEDIUM
    if score < 0.80: return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def _get_user_email(user_id: str) -> str:
    for pair in settings.user_email_map.split(","):
        if ":" in pair:
            uid, email = pair.strip().split(":", 1)
            if uid.strip() == user_id:
                return email.strip()
    return f"{user_id}@esim-platform.tn"


def _is_cumulative_trigger(
    factors: set[str], risk_level: RiskLevel, action: ActionType, risk_score: float
) -> tuple[bool, str]:
    if "LIVENESS_FAILED" in factors and action in CRITICAL_ACTIONS:
        return True, "Liveness anti-spoofing échoué sur action critique"

    if "BIOMETRIC_MISSING" in factors and action in CRITICAL_ACTIONS:
        return True, "Biométrie absente sur action critique"

    if "IMPOSSIBLE_TRAVEL" in factors and risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return True, "Déplacement géographique impossible + score élevé"

    if ("KYC_NOT_VERIFIED" in factors and "ACCOUNT_TOO_NEW" in factors and action in CRITICAL_ACTIONS):
        return True, "KYC non vérifié + compte nouveau + action critique"

    if risk_level == RiskLevel.CRITICAL and len(factors) >= 3:
        return True, f"Score critique {risk_score:.2f} avec {len(factors)} facteurs cumulés"

    if "TOR_DETECTED" in factors and len(factors & _GRAVE_SIGNALS) >= 2:
        return True, "TOR + signaux critiques multiples"

    return False, ""


def _build_step_up_advanced(
    factors: set[str], action: ActionType, auth_method: AuthMethod
) -> StepUpRequirements:
    if auth_method == AuthMethod.KEY:
        return StepUpRequirements(
            methods=[StepUpMethod.ZKP],
            reason="Réseau TOR/VPN détecté — ZKP Schnorr P-256 requis",
            timeout_seconds=300,
            zkp_challenge_endpoint="POST /v1/zkp/challenge",
        )

    if "TOR_DETECTED" in factors:
        return StepUpRequirements(
            methods=[StepUpMethod.MFA, StepUpMethod.FACIAL_RECOG, StepUpMethod.LIVENESS_CHECK],
            reason="Réseau TOR détecté — MFA + reconnaissance faciale + liveness requis",
            timeout_seconds=300,
            facial_recog_endpoint="POST /v1/biometric/challenge",
        )

    return StepUpRequirements(
        methods=[StepUpMethod.MFA, StepUpMethod.LIVENESS_CHECK],
        reason="VPN sur action critique — MFA + liveness requis",
        timeout_seconds=300,
    )


def _needs_step_up_advanced(factors: set[str], action: ActionType) -> bool:
    return (
        "TOR_DETECTED" in factors
        or ("VPN_DETECTED" in factors and action in CRITICAL_ACTIONS)
    )


async def evaluate(req: RiskEvaluationRequest) -> RiskEvaluationResponse:
    """Point d'entrée principal du Risk Engine v3 avec ML Optimal"""
    now_iso = datetime.now(timezone.utc).isoformat()
    threshold = ACTION_THRESHOLDS[req.action_type]
    auth_method = req.auth.method
    is_key_auth = (auth_method == AuthMethod.KEY)

    # ── 1. Compte déjà bloqué ?
    if await is_account_blocked(req.identity.user_id):
        logger.warning("blocked_account_rejected", user_id=req.identity.user_id, action=req.action_type)
        return RiskEvaluationResponse(
            request_id=req.request_id,
            user_id=req.identity.user_id,
            action_type=req.action_type,
            auth_method=auth_method,
            risk_score=1.0,
            risk_level=RiskLevel.CRITICAL,
            decision=RiskDecision.BLOCKED,
            threshold_used=threshold,
            factors=[],
            decision_reason="Compte bloqué — FaceID + MFA requis pour débloquer",
            block_info=BlockInfo(
                blocked_until="voir Redis",
                ttl_seconds=settings.account_block_ttl_seconds,
                required_verifications=["FACEID", "MFA"],
                unblock_endpoint="POST /v1/risk/unblock",
            ),
            evaluated_at=now_iso,
        )

    # ── 2. Scoring règles métier (S_reg)
    ctx = ScoringContext()
    score_identity(req.identity, ctx)
    score_biometric(req.biometric, req.action_type, ctx)
    score_device(req.device, ctx)
    score_history(req.history, ctx)

    s_reg = ctx.total
    factors = ctx.factor_names
    risk_level = _compute_risk_level(s_reg)

    # ── 3. ML Optimal (S_ML)
    ml_result = await ml_scorer.compute_ml_score(
        payload={
            "hour_utc": datetime.now(timezone.utc).hour,
            "day_of_week": datetime.now(timezone.utc).weekday(),
            "biometric_score": req.biometric.score if req.biometric else 0.97,
            "liveness_passed": req.biometric.liveness_passed if req.biometric else True,
            "is_tor": req.device.is_tor,
            "is_vpn": req.device.is_vpn,
            "known_device": req.device.known_device,
            "threat_intel_score": getattr(req, "threat_intel_score", 0.0),
            "failed_attempts": req.history.failed_attempts_last_24h,
            "impossible_travel": req.history.impossible_travel_detected,
            "action_criticality": {
                ActionType.READ_CONTRACT: 0.0,
                ActionType.BUY_ESIM: 0.5,
                ActionType.MIGRATION_SIM: 1.0,
                ActionType.SIGN_CONTRACT: 1.0,
            }.get(req.action_type, 0.3),
            "account_age_days": req.identity.account_age_days,
            "country": req.device.country_code or "TN",
        },
        context={
            "days_since_last": 0,
            "actions_last_hour": 2,
            "countries_last_24h": 1,
        },
        user_id=req.identity.user_id
    )

    # ── 4. Formule finale optimale
    bonus_auth = -0.08 if is_key_auth else 0.0
    s_ml_weighted = ml_result["weight_ml"] * ml_result["s_ml"]
    s_total = 0.70 * s_reg + s_ml_weighted + bonus_auth
    s_total = max(0.0, min(1.0, s_total))

    decision: RiskDecision
    reason: str
    step_up_obj = None
    block_info_obj = None

    # ── 5. Décision avec priorité TOR/VPN
    if _needs_step_up_advanced(factors, req.action_type):
        decision = RiskDecision.STEP_UP_ADVANCED
        step_up_obj = _build_step_up_advanced(factors, req.action_type, auth_method)
        net_type = "TOR" if "TOR_DETECTED" in factors else "VPN"
        reason = f"{net_type} détecté [auth={auth_method.value}] → STEP_UP_ADVANCED"

    else:
        is_trigger, trigger_reason = _is_cumulative_trigger(factors, risk_level, req.action_type, s_reg)

        if is_trigger:
            if is_key_auth:
                decision = RiskDecision.STEP_UP_ADVANCED
                step_up_obj = StepUpRequirements(
                    methods=[StepUpMethod.ZKP],
                    reason=f"[KEY] Cumul signaux → ZKP requis : {trigger_reason}",
                    timeout_seconds=300,
                    zkp_challenge_endpoint="POST /v1/zkp/challenge",
                )
                reason = f"[KEY] {trigger_reason} — ZKP requis (jamais BLOCKED)"
            else:
                blocked_at, ttl = await block_account(
                    req.identity.user_id, f"cumulative | {trigger_reason} | score={s_total:.3f}"
                )
                decision = RiskDecision.BLOCKED
                reason = f"[PASSWORD] {trigger_reason} — compte bloqué"
                block_info_obj = BlockInfo(
                    blocked_until=blocked_at,
                    ttl_seconds=ttl,
                    required_verifications=["FACEID", "MFA"],
                    unblock_endpoint="POST /v1/risk/unblock",
                )
        elif risk_level == RiskLevel.HIGH:
            decision = RiskDecision.INTERRUPTED
            reason = f"Score élevé ({s_total:.3f}) — exécution interrompue"
        elif s_total <= threshold:
            decision = RiskDecision.APPROVED
            reason = f"Score {s_total:.3f} ≤ seuil autorisé ({threshold})"
            # Enregistrer pour entraîner le ML
            await record_approved_event(req.identity.user_id, req.dict())
        elif s_total <= threshold + STEP_UP_BAND:
            decision = RiskDecision.STEP_UP
            step_up_obj = StepUpRequirements(
                methods=[StepUpMethod.MFA, StepUpMethod.EMAIL_OTP],
                reason=f"Score légèrement au-dessus du seuil ({s_total:.3f})",
                timeout_seconds=300,
            )
            reason = f"Score {s_total:.3f} > seuil {threshold} — MFA + OTP requis"
        else:
            decision = RiskDecision.INTERRUPTED
            reason = f"Score {s_total:.3f} trop élevé"

    # ── 6. Logging + Alertes
    logger.info(
        "risk_evaluated",
        request_id=req.request_id,
        user_id=req.identity.user_id,
        action=req.action_type.value,
        auth_method=auth_method.value,
        risk_score=round(s_total, 4),
        s_reg=round(s_reg, 4),
        s_ml=ml_result["s_ml"],
        s_ml_weight=ml_result["weight_ml"],
        decision=decision.value,
        factors=list(factors),
    )

    if decision in (RiskDecision.BLOCKED, RiskDecision.STEP_UP_ADVANCED, RiskDecision.INTERRUPTED):
        asyncio.ensure_future(send_security_alert(
            decision=decision.value,
            user_id=req.identity.user_id,
            user_email=_get_user_email(req.identity.user_id),
            action=req.action_type.value,
            risk_score=round(s_total, 4),
            factors=list(factors),
            request_id=req.request_id,
        ))

    # Publier l'�v�nement sur Kafka
    from app.core.kafka_client import publish_risk_evaluated
    asyncio.ensure_future(publish_risk_evaluated(
        user_id=req.identity.user_id,
        request_id=req.request_id,
        decision=decision.value,
        score=round(s_total, 4),
        action=req.action_type.value,
    ))

    return RiskEvaluationResponse(
        request_id=req.request_id,
        user_id=req.identity.user_id,
        action_type=req.action_type,
        auth_method=auth_method,
        risk_score=round(s_total, 4),
        risk_level=_compute_risk_level(s_total),
        decision=decision,
        threshold_used=threshold,
        factors=ctx.penalties,
        decision_reason=reason,
        step_up_requirements=step_up_obj,
        block_info=block_info_obj,
        evaluated_at=now_iso,
        ml_contribution={
            "weight": ml_result["weight_ml"],
            "s_ml": ml_result["s_ml"],
            "s_if": ml_result["s_if"],
            "s_user": ml_result["s_user"],
        }
    )
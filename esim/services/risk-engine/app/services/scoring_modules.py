# -*- coding: utf-8 -*-
"""
scoring_modules.py - Scoring regle metier + ML Optimal
Risk Engine v3 - Zero Trust eSIM Platform
"""

import io
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from statistics import mean
from typing import Optional

import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis
from app.models.schemas import (
    ActionType,
    BiometricData,
    DeviceContext,
    RiskFactor,
    UserHistory,
    UserIdentity,
)

settings = get_settings()
logger = get_logger("scoring")

# Actions critiques (necessitent biometrie obligatoire)
CRITICAL_ACTIONS = frozenset({
    ActionType.MIGRATION_SIM,
    ActionType.SIGN_CONTRACT,
})

HIGH_RISK_ACTIONS = frozenset({
    ActionType.BUY_ESIM,
    ActionType.MIGRATION_SIM,
    ActionType.SIGN_CONTRACT,
})


# ══════════════════════════════════════════════════════════════════════════════
# ML : Profil utilisateur individuel
# ══════════════════════════════════════════════════════════════════════════════

class UserProfiler:
    """Detecte quand CET utilisateur se comporte differemment de ses habitudes."""

    async def score(self, user_id: str, req: dict) -> float:
        try:
            redis = await get_redis()
            raw = await redis.lrange(f"ml:history:{user_id}", 0, 99)
        except Exception:
            return 0.0

        if len(raw) < 10:
            return 0.0

        try:
            history = [json.loads(x) for x in raw]
        except Exception:
            return 0.0

        usual_hours    = [h.get("hour_utc", 12) for h in history]
        usual_bio      = [h.get("bio_score", 0.97) for h in history]
        usual_countries = {h.get("country", "TN") for h in history}

        anomaly = 0.0
        current_hour = req.get("hour_utc", 12)

        # Heure inhabituelle pour CET utilisateur
        hour_min = min(usual_hours)
        hour_max = max(usual_hours)
        if not (hour_min - 2 <= current_hour <= hour_max + 2):
            anomaly += 0.35

        # Biometrie anormalement basse
        if usual_bio:
            avg_bio = mean(usual_bio)
            if req.get("biometric_score", 0.97) < avg_bio - 0.15:
                anomaly += 0.30

        # Pays jamais vu pour cet utilisateur
        if req.get("country") and req.get("country") not in usual_countries:
            anomaly += 0.25

        # Device connu mais comportement tres inhabituel
        if req.get("known_device", True) and anomaly >= 0.40:
            anomaly += 0.10

        return min(1.0, anomaly)


# ══════════════════════════════════════════════════════════════════════════════
# ML : Isolation Forest global (serialisation corrigee avec pickle/io.BytesIO)
# ══════════════════════════════════════════════════════════════════════════════

class MLScorer:
    """
    ML Optimal : Isolation Forest global + Profil utilisateur individuel.
    Formule : S_ML = 0.60 * S_IF + 0.40 * S_user
    Poids progressif : weight_ml = min(0.30, 0.30 * approved_count / 500)
    """

    def __init__(self):
        self.if_model: Optional[IsolationForest] = None
        self.profiler = UserProfiler()
        self.max_ml_weight = 0.30
        self._trained = False

    async def _load_or_train(self) -> None:
        """Charge le modele depuis Redis ou entraine un modele initial."""
        if self._trained:
            return

        try:
            redis = await get_redis()
            cached = await redis.get("ml:global_if_model")

            if cached:
                import pickle
                try:
                    self.if_model = pickle.loads(cached)
                    self._trained = True
                    logger.info("ml_model_loaded", source="redis")
                    return
                except Exception as e:
                    logger.warning("ml_model_corrupted", error=str(e))

            # Premier entrainement avec donnees simulees (comportement normal)
            logger.info("ml_first_training", samples=200)
            rng = np.random.default_rng(42)
            # Profil normal : biometrie haute (>0.85), pas de TOR/VPN, device connu
            dummy = rng.uniform(0.0, 0.3, size=(200, 15))
            dummy[:, 3] = rng.uniform(0.88, 1.0, 200)   # biometric_score haut
            dummy[:, 7] = 1.0                             # known_device = True
            dummy[:, 5] = 0.0                             # is_tor = False
            dummy[:, 6] = 0.0                             # is_vpn = False

            self.if_model = IsolationForest(
                contamination=0.05,
                n_estimators=100,
                random_state=42,
            )
            self.if_model.fit(dummy)
            self._trained = True

            # Sauvegarder en Redis (pickle vers bytes)
            import pickle
            model_bytes = pickle.dumps(self.if_model)
            await redis.set("ml:global_if_model", model_bytes, ex=86400)
            logger.info("ml_model_saved", size_bytes=len(model_bytes))

        except Exception as e:
            logger.error("ml_load_train_error", error=str(e))
            self._trained = True  # eviter boucle infinie

    def _build_vector(self, req: dict, context: dict) -> np.ndarray:
        """Vecteur 15 dimensions normalise 0->1."""
        return np.array([
            # Temporel (3)
            float(req.get("hour_utc", 12)) / 23.0,
            float(req.get("day_of_week", 3)) / 6.0,
            min(float(context.get("days_since_last", 0)) / 30.0, 1.0),
            # Biometrie (2)
            float(req.get("biometric_score", 0.97)),
            1.0 if req.get("liveness_passed", True) else 0.0,
            # Reseau / Device (4)
            1.0 if req.get("is_tor", False) else 0.0,
            1.0 if req.get("is_vpn", False) else 0.0,
            1.0 if req.get("known_device", True) else 0.0,
            float(req.get("threat_intel_score", 0.0)),
            # Historique (3)
            min(float(req.get("failed_attempts", 0)) / 10.0, 1.0),
            1.0 if req.get("impossible_travel", False) else 0.0,
            min(float(context.get("actions_last_hour", 0)) / 10.0, 1.0),
            # Contexte action (3)
            float(req.get("action_criticality", 0.3)),
            min(float(req.get("account_age_days", 0)) / 365.0, 1.0),
            min(float(context.get("countries_last_24h", 1)) / 5.0, 1.0),
        ], dtype=float)

    async def compute_ml_score(self, payload: dict, context: dict, user_id: str) -> dict:
        """
        Calcule S_ML = 0.60 * S_IF_global + 0.40 * S_user_profile
        Retourne s_ml, s_if, s_user, weight_ml, approved_samples
        """
        await self._load_or_train()

        vector = self._build_vector(payload, context)

        # Score IF global : score_samples retourne valeurs negatives pour anomalies
        # On normalise : valeur proche de 0.5 = normal, proche de 1.0 = anomalie
        s_if = 0.0
        if self.if_model is not None:
            try:
                raw = float(self.if_model.score_samples([vector])[0])
                # sklearn IF: valeurs typiquement entre -0.5 et 0.5
                # Normalisation : -0.5 -> 1.0 (anomalie), +0.5 -> 0.0 (normal)
                s_if = float(np.clip((-raw + 0.1) / 0.6, 0.0, 1.0))
            except Exception as e:
                logger.warning("ml_if_score_error", error=str(e))
                s_if = 0.0

        # Score profil individuel
        try:
            s_user = await self.profiler.score(user_id, payload)
        except Exception as e:
            logger.warning("ml_user_profile_error", error=str(e))
            s_user = 0.0

        # Combinaison
        s_ml = float(np.clip(0.60 * s_if + 0.40 * s_user, 0.0, 1.0))

        # Poids progressif (0% -> 30%)
        approved_count = 0
        try:
            redis = await get_redis()
            val = await redis.get("ml:approved_count")
            approved_count = int(val) if val else 0
        except Exception:
            pass

        weight_ml = min(self.max_ml_weight, self.max_ml_weight * (approved_count / 500.0))

        return {
            "s_ml":             round(s_ml, 4),
            "s_if":             round(s_if, 4),
            "s_user":           round(s_user, 4),
            "weight_ml":        round(weight_ml, 4),
            "approved_samples": approved_count,
        }


# Instance globale unique
ml_scorer = MLScorer()


# ══════════════════════════════════════════════════════════════════════════════
# SCORING CONTEXTE (S_reg)
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class ScoringContext:
    penalties: list[RiskFactor] = field(default_factory=list)

    def add(self, factor: str, penalty: float, description: str) -> None:
        if penalty != 0.0:
            self.penalties.append(
                RiskFactor(factor=factor, penalty=round(penalty, 4), description=description)
            )

    @property
    def total(self) -> float:
        return min(1.0, sum(p.penalty for p in self.penalties))

    @property
    def factor_names(self) -> set:
        """Noms des facteurs de risque detectes (utilise par risk_engine.py)."""
        return {p.factor for p in self.penalties}


# ══════════════════════════════════════════════════════════════════════════════
# MODULES DE SCORING REGLES METIER
# ══════════════════════════════════════════════════════════════════════════════

def score_identity(identity: UserIdentity, ctx: ScoringContext) -> None:
    if not identity.kyc_verified:
        ctx.add("KYC_NOT_VERIFIED", 0.30, "Verification KYC non completee")

    if identity.account_age_days < 7:
        ctx.add("ACCOUNT_TOO_NEW", 0.20, f"Compte trop recent ({identity.account_age_days} jours)")
    elif identity.account_age_days < 30:
        ctx.add("ACCOUNT_YOUNG", 0.18, f"Compte jeune ({identity.account_age_days} jours)")

    if identity.previous_violations > 0:
        penalty = min(0.30, identity.previous_violations * 0.10)
        ctx.add("PREVIOUS_VIOLATIONS", penalty, f"{identity.previous_violations} violation(s)")


def score_biometric(biometric: Optional[BiometricData], action: ActionType, ctx: ScoringContext) -> None:
    if biometric is None:
        if action in HIGH_RISK_ACTIONS:
            ctx.add("BIOMETRIC_MISSING", 0.50, f"Biometrie obligatoire pour {action.value}")
        return

    if not biometric.liveness_passed:
        ctx.add("LIVENESS_FAILED", 0.45, f"Liveness echoue ({biometric.challenge_type})")

    min_score = settings.biometric_min_score
    if biometric.score < min_score:
        penalty = round(min(0.40, (min_score - biometric.score) * 2.0), 4)
        ctx.add("BIOMETRIC_LOW_SCORE", penalty, f"Score FaceID {biometric.score:.2f} trop bas")


def score_device(device: DeviceContext, ctx: ScoringContext) -> None:
    if device.is_tor:
        ctx.add("TOR_DETECTED", 0.20, "Connexion via reseau TOR")
    if device.is_vpn:
        ctx.add("VPN_DETECTED", 0.20, "VPN detecte")
    if not device.known_device:
        ctx.add("UNKNOWN_DEVICE", 0.25, f"Device inconnu (IP: {device.ip_address})")


def score_history(history: UserHistory, ctx: ScoringContext) -> None:
    if history.impossible_travel_detected:
        ctx.add("IMPOSSIBLE_TRAVEL", 0.40, "Impossible travel detecte")

    if history.failed_attempts_last_24h >= 4:
        ctx.add("HIGH_FAILURE_RATE", 0.30, f"{history.failed_attempts_last_24h} echecs en 24h")
    elif history.failed_attempts_last_24h >= 2:
        ctx.add("MODERATE_FAILURE_RATE", 0.20, f"{history.failed_attempts_last_24h} echecs en 24h")


# ══════════════════════════════════════════════════════════════════════════════
# ENREGISTREMENT APPROVED (pour entrainement ML)
# ══════════════════════════════════════════════════════════════════════════════

async def record_approved_event(user_id: str, payload: dict) -> None:
    """Enregistre un APPROVED pour nourrir le ML (profil user + compteur global)."""
    try:
        redis = await get_redis()
        await redis.incr("ml:approved_count")

        # Profil individuel de l'utilisateur
        bio = payload.get("biometric") or {}
        if hasattr(bio, "dict"):
            bio = bio.dict()
        device = payload.get("device") or {}
        if hasattr(device, "dict"):
            device = device.dict()

        event = {
            "hour_utc":  datetime.now(timezone.utc).hour,
            "bio_score": bio.get("score", 0.97) if isinstance(bio, dict) else 0.97,
            "country":   device.get("country_code", "TN") if isinstance(device, dict) else "TN",
            "ts":        time.time(),
        }
        key = f"ml:history:{user_id}"
        await redis.lpush(key, json.dumps(event))
        await redis.ltrim(key, 0, 199)  # garder 200 derniers

    except Exception as e:
        logger.warning("record_approved_error", error=str(e), user_id=user_id)

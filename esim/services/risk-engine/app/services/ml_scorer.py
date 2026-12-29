"""
ML Optimal — eSIM Platform v3
Détecte les anomalies par rapport aux habitudes personnelles de l'utilisateur.
Ne duplique PAS les règles métier.
"""

import json
import time
from datetime import datetime, timezone
from statistics import mean
from typing import Dict, List

import numpy as np
from joblib import dump, load
from redis.asyncio import Redis
from sklearn.ensemble import IsolationForest

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger = get_logger("ml-scorer")


class UserProfiler:
    """Profil individuel par utilisateur (vraie valeur ajoutée du ML)."""

    async def score(self, user_id: str, req: Dict) -> float:
        redis = await get_redis()
        history_key = f"ml:history:{user_id}"
        raw = await redis.lrange(history_key, 0, 99)  # dernier 100 événements

        if len(raw) < 10:
            return 0.0  # pas assez de données → neutre

        history = [json.loads(x) for x in raw]

        usual_hours = [h["hour_utc"] for h in history]
        usual_bio = [h["bio_score"] for h in history]
        usual_countries = {h["country"] for h in history}

        anomaly = 0.0

        # 1. Heure inhabituelle pour CET utilisateur
        if req["hour_utc"] not in range(min(usual_hours) - 1, max(usual_hours) + 2):
            anomaly += 0.35

        # 2. Biométrie anormalement basse
        avg_bio = mean(usual_bio)
        if req.get("biometric_score", 0.97) < avg_bio - 0.15:
            anomaly += 0.30

        # 3. Pays jamais vu pour cet utilisateur
        if req.get("country") not in usual_countries:
            anomaly += 0.25

        # 4. Device connu mais comportement suspect
        if req.get("known_device") and anomaly > 0.30:
            anomaly += 0.10

        return min(1.0, anomaly)


class MLScorer:
    def __init__(self):
        self.if_model = None
        self.profiler = UserProfiler()
        self.min_samples_for_ml = 50
        self.max_weight_ml = 0.30

    async def load_or_train_global_if(self):
        """Charge ou entraîne l'Isolation Forest global."""
        redis = await get_redis()
        model_key = "ml:global_if_model"

        if cached := await redis.get(model_key):
            self.if_model = load(cached)  # bytes → model
            return

        # Premier entraînement : données minimales (on simule un peu pour le dev)
        logger.info("ml_first_training", msg="Entraînement initial Isolation Forest global")
        # En production on collecterait les vrais vecteurs APPROVED
        dummy_data = np.random.rand(200, 15) * 0.3  # comportement normal simulé
        self.if_model = IsolationForest(contamination=0.05, random_state=42)
        self.if_model.fit(dummy_data)
        await redis.set(model_key, dump(self.if_model, None))  # bytes

    def _build_feature_vector(self, req: Dict, context: Dict) -> np.ndarray:
        """Vecteur 15 dimensions exactement comme demandé."""
        return np.array([
            req["hour_utc"] / 23.0,
            req["day_of_week"] / 6.0,
            context.get("days_since_last", 0) / 30.0,

            req.get("biometric_score", 0.97),
            1.0 if req.get("liveness_passed", True) else 0.0,

            1.0 if req.get("is_tor", False) else 0.0,
            1.0 if req.get("is_vpn", False) else 0.0,
            1.0 if req.get("known_device", True) else 0.0,
            req.get("threat_intel_score", 0.0),

            min(req.get("failed_attempts", 0) / 10.0, 1.0),
            1.0 if req.get("impossible_travel", False) else 0.0,
            min(context.get("actions_last_hour", 0) / 10.0, 1.0),

            req.get("action_criticality", 0.0),          # 0=READ, 0.5=BUY, 1.0=MIGRATION
            req.get("account_age_days", 0) / 365.0,
            min(context.get("countries_last_24h", 1) / 5.0, 1.0),
        ], dtype=float)

    async def compute_ml_score(self, req: Dict, context: Dict, user_id: str) -> Dict:
        """Retourne S_ML + poids actuel."""
        await self.load_or_train_global_if()

        vector = self._build_feature_vector(req, context)

        # Score global Isolation Forest
        if self.if_model:
            s_if = float(max(0.0, self.if_model.score_samples([vector])[0] + 0.5))
        else:
            s_if = 0.15

        # Score profil utilisateur individuel
        s_user = await self.profiler.score(user_id, req)

        # Combinaison pondérée
        s_ml = 0.60 * s_if + 0.40 * s_user

        # Poids ML progressif selon nombre d'observations APPROVED
        redis = await get_redis()
        approved_count = int(await redis.get("ml:approved_count") or 0)
        weight_ml = min(self.max_weight_ml, self.max_weight_ml * (approved_count / 500))

        return {
            "s_ml": round(s_ml, 4),
            "s_if": round(s_if, 4),
            "s_user": round(s_user, 4),
            "weight_ml": round(weight_ml, 4),
            "approved_samples": approved_count,
        }


# Instance unique
ml_scorer = MLScorer()
"""
Circuit Breaker pour Redis.

Si Redis devient indisponible, le circuit s'ouvre et le Risk Engine
continue de fonctionner en mode dégradé (sans blacklist ni blocage).

États :
  CLOSED  → Redis OK, tout fonctionne normalement
  OPEN    → Redis KO, les appels Redis sont court-circuités
  HALF    → Test de reconnexion après le délai de récupération
"""

import asyncio
from datetime import datetime, timezone
from enum import Enum

from app.core.logging import get_logger

logger = get_logger("circuit-breaker")


class CircuitState(str, Enum):
    CLOSED    = "CLOSED"     # ✅ Normal
    OPEN      = "OPEN"       # ❌ Redis indisponible
    HALF_OPEN = "HALF_OPEN"  # 🔄 Test de reconnexion


class RedisCircuitBreaker:
    """
    Circuit Breaker pour les appels Redis.

    - failure_threshold : nombre d'échecs consécutifs avant ouverture
    - recovery_timeout  : secondes avant de tenter une reconnexion
    """

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout: float = 30.0,
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout  = recovery_timeout
        self._state            = CircuitState.CLOSED
        self._failure_count    = 0
        self._last_failure_at  = None

    @property
    def state(self) -> CircuitState:
        if self._state == CircuitState.OPEN:
            # Vérifier si le délai de récupération est écoulé
            if self._last_failure_at:
                elapsed = (datetime.now(timezone.utc) - self._last_failure_at).total_seconds()
                if elapsed >= self.recovery_timeout:
                    logger.info("circuit_half_open", elapsed=elapsed)
                    self._state = CircuitState.HALF_OPEN
        return self._state

    def record_success(self):
        """Appel Redis réussi — fermer le circuit."""
        if self._state != CircuitState.CLOSED:
            logger.info("circuit_closed", previous_state=self._state)
        self._state         = CircuitState.CLOSED
        self._failure_count = 0
        self._last_failure_at = None

    def record_failure(self):
        """Appel Redis échoué — incrémenter le compteur."""
        self._failure_count  += 1
        self._last_failure_at = datetime.now(timezone.utc)

        if self._failure_count >= self.failure_threshold:
            if self._state != CircuitState.OPEN:
                logger.error(
                    "circuit_opened",
                    failure_count=self._failure_count,
                    detail="Redis indisponible — mode dégradé activé",
                )
            self._state = CircuitState.OPEN

    @property
    def is_available(self) -> bool:
        """True si Redis est accessible (circuit CLOSED ou HALF_OPEN)."""
        return self.state in {CircuitState.CLOSED, CircuitState.HALF_OPEN}


# Singleton partagé dans toute l'application
redis_circuit_breaker = RedisCircuitBreaker(
    failure_threshold=3,
    recovery_timeout=30.0,
)


async def safe_redis_call(coro, fallback=None):
    """
    Exécute un appel Redis protégé par le circuit breaker.

    Si le circuit est OPEN → retourne le fallback sans appeler Redis.
    Si l'appel échoue → enregistre l'échec et retourne le fallback.
    """
    cb = redis_circuit_breaker

    if not cb.is_available:
        logger.warning(
            "redis_circuit_open_fallback",
            detail="Circuit ouvert — appel Redis ignoré",
        )
        return fallback

    try:
        result = await coro
        cb.record_success()
        return result
    except Exception as exc:
        cb.record_failure()
        logger.error("redis_call_failed", error=str(exc), state=cb.state)
        return fallback

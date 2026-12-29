"""
Gestion des comptes bloqués via Redis.

Lorsqu'un compte reçoit une décision BLOCKED :
  - Une clé Redis est créée avec un TTL configurable
  - Toute action ultérieure retourne immédiatement BLOCKED
  - Le déblocage nécessite FaceID + Liveness + MFA simultanément
"""

from datetime import datetime, timezone

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

BLOCK_KEY_PREFIX = "blocked_account:"

settings = get_settings()
logger   = get_logger("account-manager")


async def block_account(user_id: str, reason: str) -> tuple[str, int]:
    """
    Bloque un compte dans Redis.

    Returns:
        (blocked_at_iso, ttl_seconds)
    """
    redis       = await get_redis()
    key         = f"{BLOCK_KEY_PREFIX}{user_id}"
    ttl         = settings.account_block_ttl_seconds
    blocked_at  = datetime.now(timezone.utc).isoformat()

    await redis.setex(key, ttl, blocked_at)

    logger.warning(
        "account_blocked",
        user_id=user_id,
        reason=reason,
        ttl_seconds=ttl,
        blocked_at=blocked_at,
    )
    return blocked_at, ttl


async def is_account_blocked(user_id: str) -> bool:
    """Vérifie si un compte est actuellement bloqué dans Redis."""
    redis = await get_redis()
    return bool(await redis.exists(f"{BLOCK_KEY_PREFIX}{user_id}"))


async def unblock_account(user_id: str, unblocked_by: str) -> bool:
    """
    Supprime le blocage Redis d'un compte.

    Returns:
        True si le compte était bloqué et a été débloqué, False sinon.
    """
    redis  = await get_redis()
    result = await redis.delete(f"{BLOCK_KEY_PREFIX}{user_id}")

    if result:
        logger.info(
            "account_unblocked",
            user_id=user_id,
            unblocked_by=unblocked_by,
            unblocked_at=datetime.now(timezone.utc).isoformat(),
        )
    return bool(result)

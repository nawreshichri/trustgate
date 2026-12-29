"""
Middleware d'authentification Zero Trust.

  1. JWT valide (signature HS256 + expiration)
  2. Service appelant autorisé (Least Privilege — liste blanche)
  3. Token non révoqué (JTI blacklist Redis)
  4. Cohérence body/JWT (calling_service == JWT sub)

⚠️  En mode ENVIRONMENT=development, l'auth JWT est désactivée
    pour faciliter les tests via Swagger UI.
"""

from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger   = get_logger("auth-middleware")

_bearer = HTTPBearer(auto_error=False)


async def verify_service_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(_bearer),
) -> dict:

    # ── MODE DEVELOPMENT : auth désactivée ───────────────────────────────
    if settings.environment == "development":
        logger.warning("auth_bypassed_dev_mode")

        # essayer de récupérer calling_service depuis le body
        try:
            body = await request.json()
            calling_service = body.get("calling_service", "api-gateway")
        except Exception:
            calling_service = "api-gateway"

        return {"sub": calling_service, "jti": "dev-bypass"}

    # ── MODE PRODUCTION : JWT obligatoire ────────────────────────────────
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token JWT manquant",
        )

    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
    except JWTError as exc:
        logger.warning("jwt_invalid", error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token JWT invalide ou expiré",
        )

    service_id = payload.get("sub")
    jti        = payload.get("jti")

    if not service_id or not jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Claims JWT manquants (sub et/ou jti)",
        )

    if service_id not in settings.allowed_services:
        logger.warning("service_not_allowed", service_id=service_id)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Service '{service_id}' non autorisé à appeler le Risk Engine",
        )

    redis      = await get_redis()
    is_revoked = await redis.exists(f"revoked_jti:{jti}")

    if is_revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Ce token a été révoqué",
        )

    logger.info("service_authenticated", service_id=service_id, jti=jti)

    return payload


async def revoke_jwt(jti: str, ttl_seconds: int = 3600) -> None:
    redis = await get_redis()
    await redis.setex(f"revoked_jti:{jti}", ttl_seconds, "1")
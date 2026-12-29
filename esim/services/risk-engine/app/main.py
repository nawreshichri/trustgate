"""
Point d'entrée du Central Risk Engine.

Lance l'application FastAPI avec :
  - Logging JSON structuré
  - Rate limiting par IP (SlowAPI)
  - Métriques Prometheus (/metrics)
  - Gestion propre du cycle de vie Redis
  - Handlers d'erreurs uniformes
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.config import get_settings
from app.core.logging import get_logger, setup_logging
from app.core.redis_client import close_redis
from app.routers.risk import router as risk_router

settings = get_settings()
setup_logging()
logger  = get_logger("main")
limiter = Limiter(key_func=get_remote_address)


# ═══════════════════════════════════════════════════════════════════════════
# LIFESPAN — démarrage / arrêt propre
# ═══════════════════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "risk_engine_starting",
        environment=settings.environment,
        version="",
    )
    yield
    await close_redis()
    logger.info("risk_engine_stopped")


# ═══════════════════════════════════════════════════════════════════════════
# APPLICATION
# ═══════════════════════════════════════════════════════════════════════════

app = FastAPI(
    title="Central Risk Engine",
    description=(
        "**Cœur Zero Trust** de la plateforme eSIM.\n\n"
        "Évalue le risque de chaque action critique et retourne :\n"
        "- `APPROVED` → flux continue\n"
        "- `STEP_UP` → vérification supplémentaire\n"
        "- `INTERRUPTED` → risque HIGH, exécution stoppée\n"
        "- `BLOCKED` → risque CRITICAL, compte bloqué → FaceID + MFA\n\n"
        "Tous les endpoints (sauf `/health`) nécessitent un JWT interne valide."
    ),
    
    # Désactiver Swagger en production (Zero Trust — pas d'exposition d'API)
    docs_url="/docs" if settings.environment != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

# Rate limiting global
app.state.limiter = limiter

# Prometheus (si disponible)
try:
    from prometheus_fastapi_instrumentator import Instrumentator
    Instrumentator().instrument(app).expose(app, endpoint="/metrics")
except ImportError:
    logger.warning("prometheus_not_available", detail="pip install prometheus-fastapi-instrumentator")

# Routeurs
app.include_router(risk_router)


# ═══════════════════════════════════════════════════════════════════════════
# EXCEPTION HANDLERS
# ═══════════════════════════════════════════════════════════════════════════

@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    logger.warning("rate_limit_exceeded", ip=request.client.host, path=request.url.path)
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={"detail": "Trop de requêtes — réessayez dans un moment"},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    logger.warning("validation_error", errors=exc.errors(), path=request.url.path)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.errors()},
    )


@app.exception_handler(Exception)
async def generic_error_handler(request: Request, exc: Exception):
    logger.error("unhandled_exception", error=str(exc), path=request.url.path, exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Erreur interne — voir les logs d'audit"},
    )

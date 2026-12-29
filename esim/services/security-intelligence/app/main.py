from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from prometheus_fastapi_instrumentator import Instrumentator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from app.core.redis_client import close_redis
from app.routers import did, intelligence, zkp

limiter = Limiter(key_func=get_remote_address)   # ← créer ici

@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await close_redis()

app = FastAPI(title="Security Intelligence", version="1.0.0", lifespan=lifespan, docs_url="/docs")

app.state.limiter = limiter                       # ← attacher à app.state
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

app.include_router(intelligence.router)
app.include_router(did.router)
app.include_router(zkp.router)

Instrumentator().instrument(app).expose(app)

@app.get("/")
async def root():
    return {"service": "security-intelligence", "version": "1.0.0",
            "modules": {"threat_intel": "AbuseIPDB + VirusTotal", "device_fp": "Trust scoring",
                        "behaviour": "Anomaly detection", "did": "did:key + Verifiable Credentials",
                        "zkp": "Schnorr P-256", "keycloak": "RBAC + ABAC"},
            "docs": "/docs"}
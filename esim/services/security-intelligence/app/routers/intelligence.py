"""Routes : Threat Intel + Device + Behaviour + orchestration."""
import asyncio
from fastapi import APIRouter, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
from app.core.logging import get_logger
from app.models.schemas import (BehaviourRequest, DeviceCheckRequest,
    FullEnrichmentRequest, FullEnrichmentResponse, ThreatCheckRequest)
from app.services.behaviour_analysis import analyze_behaviour, get_behaviour_profile
from app.services.device_fingerprint import check_device, list_user_devices
from app.services.threat_intel import enrich_ip

logger  = get_logger("intel-router")
limiter = Limiter(key_func=get_remote_address)
router  = APIRouter(prefix="/v1/intel", tags=["Security Intelligence"])


@router.post("/enrich", response_model=FullEnrichmentResponse,
             summary="Enrichissement complet — Threat + Device + Behaviour en parallèle")
@limiter.limit("120/minute")
async def enrich_endpoint(request: Request, p: FullEnrichmentRequest):
    threat, device, beh = await asyncio.gather(
        enrich_ip(p.ip),
        check_device(p.user_id, p.user_agent, p.ip, p.accept_language),
        analyze_behaviour(p.user_id, p.action_type, p.ip, p.country),
    )
    total = min(round(threat.get("risk_penalty",0) + device.get("penalty",0) + beh.risk_penalty, 3), 1.0)
    factors = []
    if threat.get("is_tor"):                         factors.append("TOR_DETECTED")
    if threat.get("combined_score",0) >= 0.5:        factors.append(f"MALICIOUS_IP:{threat['combined_score']:.2f}")
    if not device.get("known"):                      factors.append("UNKNOWN_DEVICE")
    factors.extend(beh.flags)
    decision = "BLOCK" if total>=0.70 or threat.get("decision")=="BLOCK" else "WARN" if total>=0.30 else "ALLOW"
    logger.info("enrichment", user_id=p.user_id, penalty=total, decision=decision)
    return FullEnrichmentResponse(
        user_id=p.user_id, total_penalty=total,
        threat_intel=threat,
        device={"known": device.get("known"), "trust_level": device.get("trust_level"),
                "penalty": device.get("penalty"), "device_info": device.get("device_info",{})},
        behaviour={"anomaly_score": beh.anomaly_score, "flags": beh.flags,
                   "count_1h": beh.action_count_1h, "velocity": beh.velocity, "risk_penalty": beh.risk_penalty},
        decision=decision, factors=factors,
    )


@router.post("/threat", summary="AbuseIPDB + VirusTotal")
@limiter.limit("60/minute")
async def threat_endpoint(request: Request, p: ThreatCheckRequest):
    return await enrich_ip(p.ip)


@router.post("/device", summary="Device Fingerprinting")
@limiter.limit("120/minute")
async def device_endpoint(request: Request, p: DeviceCheckRequest):
    r = await check_device(p.user_id, p.user_agent, p.ip, p.accept_language, p.extra_headers)
    return {**r, "fingerprint_id": r["fingerprint_id"][:16]+"..."}


@router.post("/behaviour", summary="Behaviour Analysis")
@limiter.limit("120/minute")
async def behaviour_endpoint(request: Request, p: BehaviourRequest):
    r = await analyze_behaviour(p.user_id, p.action_type, p.ip, p.country)
    return {"anomaly_score": r.anomaly_score, "flags": r.flags, "count_1h": r.action_count_1h,
            "velocity": r.velocity, "unusual_hour": r.unusual_hour, "multi_country": r.multi_country,
            "risk_penalty": r.risk_penalty}


@router.get("/devices/{user_id}", summary="Devices connus d'un utilisateur")
@limiter.limit("30/minute")
async def devices_endpoint(request: Request, user_id: str):
    return {"user_id": user_id, "devices": await list_user_devices(user_id)}


@router.get("/profile/{user_id}", summary="Profil comportemental")
@limiter.limit("30/minute")
async def profile_endpoint(request: Request, user_id: str):
    return await get_behaviour_profile(user_id)


@router.api_route("/health", methods=["GET", "HEAD"])
async def health():
    return {"status": "ok", "service": "security-intelligence", "version": "1.0.0",
            "modules": ["threat_intel","device_fp","behaviour","did","zkp","keycloak"]}

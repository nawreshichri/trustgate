"""Threat Intelligence — AbuseIPDB + VirusTotal avec cache Redis."""
import json, time
import httpx
from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger   = get_logger("threat-intel")


async def check_abuseipdb(ip: str) -> dict:
    redis = await get_redis()
    key   = f"threat:abuse:{ip}"
    if cached := await redis.get(key):
        return json.loads(cached)
    if not settings.abuseipdb_api_key:
        return {"ip": ip, "source": "mock", "abuse_score": 0, "is_tor": False, "threat_level": "CLEAN",
                "note": "Configurer ABUSEIPDB_API_KEY pour données réelles"}
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get("https://api.abuseipdb.com/api/v2/check",
                headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90})
            r.raise_for_status()
            d = r.json().get("data", {})
        score = d.get("abuseConfidenceScore", 0)
        result = {
            "ip": ip, "source": "abuseipdb",
            "abuse_score": score,
            "country":     d.get("countryCode", "??"),
            "isp":         d.get("isp", ""),
            "total_reports": d.get("totalReports", 0),
            "is_tor":      d.get("isTor", False),
            "threat_level": "CRITICAL" if score>=80 else "HIGH" if score>=50 else "MEDIUM" if score>=25 else "CLEAN",
        }
        await redis.setex(key, settings.threat_cache_ttl, json.dumps(result))
        return result
    except Exception as exc:
        logger.error("abuseipdb_error", ip=ip, error=str(exc))
        return {"ip": ip, "source": "abuseipdb", "abuse_score": 0, "is_tor": False, "threat_level": "CLEAN"}


async def check_virustotal(ip: str) -> dict:
    redis = await get_redis()
    key   = f"threat:vt:{ip}"
    if cached := await redis.get(key):
        return json.loads(cached)
    if not settings.virustotal_api_key:
        return {"ip": ip, "source": "mock", "malicious_count": 0, "threat_level": "CLEAN",
                "note": "Configurer VIRUSTOTAL_API_KEY pour données réelles"}
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            r = await c.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": settings.virustotal_api_key})
            if r.status_code == 404:
                return {"ip": ip, "source": "virustotal", "malicious_count": 0, "threat_level": "CLEAN"}
            r.raise_for_status()
            stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        mal = stats.get("malicious", 0)
        result = {
            "ip": ip, "source": "virustotal",
            "malicious_count":  mal,
            "suspicious_count": stats.get("suspicious", 0),
            "reputation":       r.json().get("data", {}).get("attributes", {}).get("reputation", 0),
            "threat_level": "CRITICAL" if mal>=10 else "HIGH" if mal>=5 else "MEDIUM" if mal>=2 else "LOW" if mal>=1 else "CLEAN",
        }
        await redis.setex(key, settings.threat_cache_ttl, json.dumps(result))
        return result
    except Exception as exc:
        logger.error("virustotal_error", ip=ip, error=str(exc))
        return {"ip": ip, "source": "virustotal", "malicious_count": 0, "threat_level": "CLEAN"}


async def enrich_ip(ip: str) -> dict:
    import asyncio
    abuse, vt = await asyncio.gather(check_abuseipdb(ip), check_virustotal(ip))
    abuse_norm = abuse.get("abuse_score", 0) / 100.0
    vt_norm    = min(vt.get("malicious_count", 0) / 20.0, 1.0)
    combined   = round(abuse_norm * 0.6 + vt_norm * 0.4, 3)
    is_tor     = abuse.get("is_tor", False)
    if is_tor:
        combined = max(combined, 0.80)
    decision = "BLOCK" if combined >= 0.5 or is_tor else "WARN" if combined >= 0.25 else "ALLOW"
    penalty  = 0.50 if is_tor else 0.45 if combined>=0.80 else 0.30 if combined>=0.50 else 0.15 if combined>=0.25 else 0.0
    parts = []
    if is_tor: parts.append("Nœud Tor")
    if abuse.get("abuse_score", 0) >= 50: parts.append(f"AbuseIPDB:{abuse['abuse_score']}%")
    if vt.get("malicious_count", 0) > 0: parts.append(f"VT:{vt['malicious_count']} moteurs")
    return {
        "ip": ip, "combined_score": combined, "decision": decision,
        "is_tor": is_tor, "risk_penalty": penalty,
        "abuseipdb": abuse, "virustotal": vt,
        "summary": {
            "level":  "CRITICAL" if combined>=0.80 else "HIGH" if combined>=0.50 else "MEDIUM" if combined>=0.25 else "CLEAN",
            "block":  decision == "BLOCK",
            "reason": " | ".join(parts) if parts else "IP propre",
        }
    }

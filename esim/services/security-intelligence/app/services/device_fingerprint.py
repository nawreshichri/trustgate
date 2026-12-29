"""Device Fingerprinting — Détection d'appareils inconnus avec trust scoring."""
import hashlib, json, time
from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger   = get_logger("device-fp")


def compute_fingerprint(user_agent: str, ip: str, lang: str = "fr", extra: dict | None = None) -> str:
    subnet = ".".join(ip.split(".")[:3]) + ".0/24"
    raw    = f"{user_agent.lower().strip()}|{subnet}|{lang.lower().split(',')[0]}|{json.dumps(extra or {}, sort_keys=True)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def parse_user_agent(ua: str) -> dict:
    u = ua.lower()
    os_f   = "Android" if "android" in u else "iOS" if any(k in u for k in ["iphone","ipad"]) else "Windows" if "windows" in u else "macOS" if "mac os" in u else "Linux" if "linux" in u else "Unknown"
    brw    = "Chrome" if "chrome" in u and "edg" not in u else "Firefox" if "firefox" in u else "Safari" if "safari" in u and "chrome" not in u else "Edge" if "edg" in u else "Unknown"
    dtype  = "mobile" if any(k in u for k in ["mobile","android","iphone"]) else "tablet" if "ipad" in u else "bot" if "bot" in u else "desktop"
    return {"os_family": os_f, "browser_family": brw, "device_type": dtype, "is_mobile": dtype=="mobile", "is_bot": dtype=="bot"}


async def check_device(user_id: str, user_agent: str, ip: str, lang: str = "fr", extra: dict | None = None) -> dict:
    redis    = await get_redis()
    fp_id    = compute_fingerprint(user_agent, ip, lang, extra)
    ua_info  = parse_user_agent(user_agent)
    key      = f"device:known:{user_id}:{fp_id}"
    existing = await redis.get(key)
    now      = time.time()

    if existing:
        d = json.loads(existing)
        d["last_seen"]   = now
        d["seen_count"] += 1
        d["trust_level"] = min(0.5 + (now - d["first_seen"]) / 86400 / 60, 1.0)
        await redis.setex(key, settings.device_cache_ttl, json.dumps(d))
        return {"known": True, "fingerprint_id": fp_id, "trust_level": d["trust_level"],
                "penalty": 0.0, "device_info": ua_info, "seen_count": d["seen_count"]}

    device = {"fingerprint_id": fp_id, "user_agent": user_agent[:200], "os_family": ua_info["os_family"],
              "browser_family": ua_info["browser_family"], "ip_subnet": ".".join(ip.split(".")[:3])+".0/24",
              "first_seen": now, "last_seen": now, "trust_level": 0.10, "seen_count": 1}
    await redis.setex(key, settings.device_cache_ttl, json.dumps(device))
    penalty = 0.20 if ua_info["is_bot"] else 0.15
    logger.info("new_device", user_id=user_id, fp=fp_id[:16], os=ua_info["os_family"])
    return {"known": False, "fingerprint_id": fp_id, "trust_level": 0.10,
            "penalty": penalty, "device_info": ua_info, "seen_count": 1, "alert": "Nouveau device détecté"}


async def list_user_devices(user_id: str) -> list:
    redis = await get_redis()
    keys  = await redis.keys(f"device:known:{user_id}:*")
    out   = []
    for k in keys:
        if raw := await redis.get(k):
            d = json.loads(raw)
            out.append({"fingerprint_id": d["fingerprint_id"][:16]+"...", "os": d["os_family"],
                        "browser": d["browser_family"], "trust_level": d["trust_level"],
                        "seen_count": d["seen_count"], "first_seen": d["first_seen"], "last_seen": d["last_seen"]})
    return sorted(out, key=lambda x: x["last_seen"], reverse=True)

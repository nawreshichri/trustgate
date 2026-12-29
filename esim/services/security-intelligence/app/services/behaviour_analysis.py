"""Behaviour Analysis — Détection d'anomalies comportementales en temps réel."""
import json, time
from dataclasses import dataclass
from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger   = get_logger("behaviour")


@dataclass
class BehaviourScore:
    anomaly_score: float
    flags: list
    action_count_1h: int
    action_count_24h: int
    velocity: float
    unusual_hour: bool
    multi_country: bool
    risk_penalty: float


async def analyze_behaviour(user_id: str, action_type: str, ip: str, country: str, ts: float | None = None) -> BehaviourScore:
    redis = await get_redis()
    now   = ts or time.time()
    key   = f"behaviour:actions:{user_id}"
    await redis.lpush(key, json.dumps({"action": action_type, "ip": ip, "country": country, "ts": now}))
    await redis.expire(key, 86400)
    await redis.ltrim(key, 0, 999)

    all_raw = await redis.lrange(key, 0, -1)
    c_1h = c_24h = 0
    countries_1h: set = set()
    recent_ts = []
    for raw in all_raw:
        try:
            a = json.loads(raw)
            age = now - a["ts"]
            if age <= 3600:
                c_1h += 1
                countries_1h.add(a.get("country", "??"))
                recent_ts.append(a["ts"])
            if age <= 86400:
                c_24h += 1
        except Exception:
            continue

    velocity = 0.0
    if len(recent_ts) >= 2:
        window = max(recent_ts) - min(recent_ts)
        if window > 0:
            velocity = len(recent_ts) / (window / 60)

    import datetime as dt
    hour         = dt.datetime.fromtimestamp(now, dt.timezone.utc).hour
    unusual_hour = 2 <= hour <= 6
    multi_country = len(countries_1h) > 1

    score = 0.0
    flags = []
    if c_1h > settings.max_actions_per_window:
        flags.append(f"EXCESS_ACTIONS_1H:{c_1h}")
        score += 0.30
    if velocity > 5:
        flags.append(f"HIGH_VELOCITY:{velocity:.1f}/min")
        score += 0.25
    if unusual_hour:
        flags.append(f"UNUSUAL_HOUR:{hour}h")
        score += 0.10
    if multi_country:
        flags.append(f"MULTI_COUNTRY:{','.join(countries_1h)}")
        score += 0.35

    score = min(score, 1.0)
    if flags:
        logger.warning("behaviour_anomaly", user_id=user_id, flags=flags, score=score)
    return BehaviourScore(round(score,3), flags, c_1h, c_24h, round(velocity,2), unusual_hour, multi_country, round(score*0.30,3))


async def get_behaviour_profile(user_id: str) -> dict:
    redis   = await get_redis()
    all_raw = await redis.lrange(f"behaviour:actions:{user_id}", 0, 99)
    actions = []
    for raw in all_raw:
        try: actions.append(json.loads(raw))
        except Exception: pass
    now = time.time()
    return {
        "user_id":  user_id,
        "count_1h": sum(1 for a in actions if now-a["ts"]<=3600),
        "count_24h": len(actions),
        "countries": list({a.get("country","??") for a in actions[:20]}),
        "action_types": {a["action"]: sum(1 for x in actions if x["action"]==a["action"]) for a in actions[:20]},
    }

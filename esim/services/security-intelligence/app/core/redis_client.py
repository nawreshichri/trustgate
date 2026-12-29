import redis.asyncio as aioredis
from app.core.config import get_settings

_client = None

async def get_redis():
    global _client
    if _client is None:
        _client = aioredis.from_url(get_settings().redis_url, encoding="utf-8", decode_responses=True)
    return _client

async def close_redis():
    global _client
    if _client:
        await _client.close()
        _client = None

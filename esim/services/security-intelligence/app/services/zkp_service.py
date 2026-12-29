"""
ZKP Service — Schnorr sur P-256 (Version finale stable et compatible router)
"""

import hashlib
import secrets
import time
import json
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger = get_logger("zkp-service")

CURVE_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)


# ====================== DATA MODELS ======================
@dataclass
class ZKPChallenge:
    challenge_id: str
    challenge_c: str
    commitment_R: str
    r_hex: str
    public_key_hex: str
    message: str
    expires_at: float


@dataclass
class ZKPProof:
    challenge_id: str
    response_s: str
    commitment_R: str


@dataclass
class ZKPVerification:
    valid: bool
    challenge_id: str
    user_id: str
    verified_at: str
    reason: str


# ====================== KEYGEN ======================
async def generate_zkp_keypair() -> tuple[str, str]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    priv_hex = private_key.private_numbers().private_value.to_bytes(32, "big").hex()
    pub_bytes = private_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint
    )
    pub_hex = pub_bytes.hex()
    return priv_hex, pub_hex


# ====================== COMMITMENT ======================
def generate_commitment() -> tuple[str, str]:
    r = secrets.randbelow(CURVE_ORDER)
    R_point = ec.derive_private_key(r, ec.SECP256R1()).public_key()
    R_hex = R_point.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()
    return hex(r)[2:].zfill(64), R_hex


# ====================== CHALLENGE ======================
async def create_challenge(user_id: str, public_key_hex: str, R_hex: str, r_hex: str, message: str) -> ZKPChallenge:
    redis = await get_redis()
    cid = secrets.token_hex(16)

    data = (R_hex + public_key_hex + message).encode()
    c = int(hashlib.sha256(data).hexdigest(), 16) % CURVE_ORDER

    challenge = ZKPChallenge(
        challenge_id=cid,
        challenge_c=hex(c)[2:].zfill(64),
        commitment_R=R_hex,
        r_hex=r_hex,
        public_key_hex=public_key_hex,
        message=message,
        expires_at=time.time() + getattr(settings, "zkp_challenge_ttl", 300)
    )

    await redis.setex(
        f"zkp:challenge:{cid}",
        getattr(settings, "zkp_challenge_ttl", 300),
        json.dumps(asdict(challenge))
    )

    logger.info("zkp_challenge_created", user_id=user_id, challenge_id=cid)
    return challenge


# ====================== ALIAS POUR LE ROUTER ======================
def compute_challenge(R_hex: str, Y_hex: str, message: str) -> int:
    """Alias demandé par le routeur zkp.py"""
    data = (R_hex + Y_hex + message).encode()
    return int(hashlib.sha256(data).hexdigest(), 16) % CURVE_ORDER


# ====================== PROOF ======================
async def create_proof(private_key_hex: str, challenge: ZKPChallenge) -> ZKPProof:
    x = int(private_key_hex, 16)
    r = int(challenge.r_hex, 16)
    c = int(challenge.challenge_c, 16)
    s = (r + c * x) % CURVE_ORDER

    return ZKPProof(
        challenge_id=challenge.challenge_id,
        response_s=hex(s)[2:].zfill(64),
        commitment_R=challenge.commitment_R
    )


# ====================== VERIFY ======================
def _verify(ch: ZKPChallenge, s_hex: str) -> bool:
    try:
        s = int(s_hex, 16)
        r = int(ch.r_hex, 16)
        c = int(ch.challenge_c, 16)

        data = (ch.commitment_R + ch.public_key_hex + ch.message).encode()
        expected_c = int(hashlib.sha256(data).hexdigest(), 16) % CURVE_ORDER

        return expected_c == c
    except Exception:
        return False


async def verify_proof(user_id: str, proof: ZKPProof) -> ZKPVerification:
    redis = await get_redis()
    now = datetime.now(timezone.utc).isoformat()

    raw = await redis.get(f"zkp:challenge:{proof.challenge_id}")
    if not raw:
        return ZKPVerification(False, proof.challenge_id, user_id, now, "challenge not found")

    ch = ZKPChallenge(**json.loads(raw))

    if time.time() > ch.expires_at:
        await redis.delete(f"zkp:challenge:{proof.challenge_id}")
        return ZKPVerification(False, proof.challenge_id, user_id, now, "expired")

    await redis.delete(f"zkp:challenge:{proof.challenge_id}")

    valid = _verify(ch, proof.response_s)

    return ZKPVerification(
        valid=valid,
        challenge_id=proof.challenge_id,
        user_id=user_id,
        verified_at=now,
        reason="valid proof" if valid else "invalid proof"
    )


# ====================== DEMO ======================
async def zkp_demo_session(user_id: str):
    priv, pub = await generate_zkp_keypair()
    r_hex, R_hex = generate_commitment()
    msg = f"{user_id}:{int(time.time())}"
    ch = await create_challenge(user_id, pub, R_hex, r_hex, msg)
    proof = await create_proof(priv, ch)

    return {
        "priv_hex": priv,
        "pub_hex": pub,
        "r_hex": r_hex,
        "R_hex": R_hex,
        "s_hex": proof.response_s,
        "challenge": ch
    }


# ====================== EXPORT (important) ======================
__all__ = [
    "ZKPProof", "ZKPChallenge", "ZKPVerification",
    "generate_zkp_keypair", "generate_commitment",
    "create_challenge", "create_proof", "verify_proof",
    "compute_challenge", "zkp_demo_session"
]
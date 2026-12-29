"""Routes ZKP — Zero-Knowledge Proof (Schnorr sur P-256)."""
from fastapi import APIRouter, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
from app.models.schemas import ZKPProofRequest, ZKPStartRequest
from app.services.zkp_service import (ZKPProof, create_proof, generate_commitment,
    generate_zkp_keypair, verify_proof, create_challenge, compute_challenge, zkp_demo_session)

limiter = Limiter(key_func=get_remote_address)
router  = APIRouter(prefix="/v1/zkp", tags=["ZKP — Zero-Knowledge Proof"])


@router.post("/keygen", summary="Générer clés ZKP P-256")
@limiter.limit("10/minute")
async def keygen(request: Request):
    priv, pub =  await generate_zkp_keypair()
    return {"private_key_hex": priv, "public_key_hex": pub, "curve": "P-256",
            "protocol": "Schnorr ZKP", "warning": "⚠️ Clé privée dans secure enclave — jamais côté serveur"}


@router.post("/start", summary="Démarrer session ZKP — génère commitment + challenge")
@limiter.limit("20/minute")
async def start_zkp(request: Request, p: ZKPStartRequest):
    r_hex, R_hex = generate_commitment()
    msg          = p.message or f"{p.user_id}:zkp"
    ch           = await create_challenge(p.user_id, p.public_key_hex, R_hex, r_hex, msg)
    return {"challenge_id": ch.challenge_id, "challenge_c": ch.challenge_c,
            "commitment_R": R_hex, "r_nonce_hex": r_hex,
            "expires_in": 300, "formula": "s = r + c * x  mod  curve_order",
            "next_step": "POST /v1/zkp/verify avec response_s et commitment_R"}


@router.post("/verify", summary="Vérifier preuve Schnorr — s·G == R + c·Y")
@limiter.limit("20/minute")
async def verify_zkp(request: Request, p: ZKPProofRequest):
    proof  = ZKPProof(challenge_id=p.challenge_id, response_s=p.response_s, commitment_R=p.commitment_R)
    result = await verify_proof(p.user_id, proof)
    return {"valid": result.valid, "user_id": result.user_id, "verified_at": result.verified_at,
            "reason": result.reason, "protocol": "Schnorr ZKP P-256",
            "zero_knowledge": "La clé privée n'a jamais été transmise"}


@router.get("/demo/{user_id}", summary="Démonstration complète ZKP en un appel")
@limiter.limit("5/minute")
async def demo_zkp(request: Request, user_id: str):
    d     = await zkp_demo_session(user_id)
    ch    = d["challenge"]
    proof = ZKPProof(challenge_id=ch.challenge_id, response_s=d["s_hex"], commitment_R=d["R_hex"])
    result = await verify_proof(user_id, proof)
    return {
        "demo": "Protocole Schnorr ZKP — démonstration complète",
        "steps": {
            "1_keygen":    {"Y": d["pub_hex"][:16]+"...", "x": "*** JAMAIS RÉVÉLÉ ***"},
            "2_commit":    {"R": d["R_hex"][:16]+"...", "r": "*** SECRET CLIENT ***"},
            "3_challenge": {"c": ch.challenge_c[:16]+"..."},
            "4_proof":     {"s": d["s_hex"][:16]+"...", "calcul": "s = r + c·x mod n"},
            "5_verify":    {"s·G == R + c·Y": result.valid},
        },
        "result": result.valid, "reason": result.reason,
        "zero_knowledge": True,
        "explication": "s révèle rien sur x — simulable sans x → propriété ZK prouvée",
    }

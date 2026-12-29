"""Routes DID — Decentralized Identity."""
from fastapi import APIRouter, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
from app.models.schemas import DIDAuthRequest, DIDGenerateRequest, DIDRegisterRequest, VCIssueRequest, VCVerifyRequest
from app.services.did_service import (authenticate_with_did, generate_did_challenge,
    generate_did_keypair, issue_verifiable_credential, register_did,
    resolve_did_document, resolve_user_did, verify_credential)

limiter = Limiter(key_func=get_remote_address)
router  = APIRouter(prefix="/v1/did", tags=["DID — Decentralized Identity"])


@router.post("/generate", summary="Générer DID did:key + clés Ed25519")
@limiter.limit("10/minute")
async def generate(request: Request, p: DIDGenerateRequest):
    kp  = generate_did_keypair(p.user_id)
    doc = resolve_did_document(kp["did"])
    return {**kp, "did_document": doc,
            "steps": {"1":"Stocker clé privée dans secure enclave","2":"Appeler /v1/did/register","3":"Auth via /v1/did/challenge + /v1/did/authenticate"}}


@router.post("/register", summary="Enregistrer DID utilisateur")
@limiter.limit("10/minute")
async def register(request: Request, p: DIDRegisterRequest):
    return {"registered": await register_did(p.user_id, p.did, p.public_key_hex), "did": p.did}


@router.get("/resolve/{did:path}", summary="Résoudre DID → DID Document W3C")
@limiter.limit("60/minute")
async def resolve(request: Request, did: str):
    return resolve_did_document(did)


@router.get("/challenge/{user_id}", summary="Obtenir challenge d'authentification DID")
@limiter.limit("20/minute")
async def challenge(request: Request, user_id: str):
    nonce    = await generate_did_challenge(user_id)
    did_info = await resolve_user_did(user_id)
    return {"user_id": user_id, "challenge": nonce, "did": did_info.get("did") if did_info else None,
            "expires_in": 300, "instruction": "Signer avec clé privée Ed25519 → base64url"}


@router.post("/authenticate", summary="Auth passwordless via DID + signature Ed25519")
@limiter.limit("10/minute")
async def authenticate(request: Request, p: DIDAuthRequest):
    return await authenticate_with_did(p.user_id, p.did, p.signed_challenge, p.challenge)


@router.post("/vc/issue", summary="Émettre Verifiable Credential W3C")
@limiter.limit("10/minute")
async def issue_vc(request: Request, p: VCIssueRequest):
    return issue_verifiable_credential(p.issuer_did, p.issuer_private_key_hex, p.subject_did, p.claims, p.validity_hours)


@router.post("/vc/verify", summary="Vérifier Verifiable Credential")
@limiter.limit("60/minute")
async def verify_vc(request: Request, p: VCVerifyRequest):
    return verify_credential(p.credential)


@router.get("/user/{user_id}", summary="DID enregistré d'un utilisateur")
@limiter.limit("30/minute")
async def get_user_did(request: Request, user_id: str):
    info = await resolve_user_did(user_id)
    if not info: return {"user_id": user_id, "registered": False}
    return {"user_id": user_id, "registered": True, "did": info["did"],
            "registered_at": info.get("registered_at"), "did_document": resolve_did_document(info["did"])}

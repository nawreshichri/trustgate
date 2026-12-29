"""
DID — Decentralized Identity (did:key + Ed25519)
================================================
Standard W3C DID Core + Verifiable Credentials.

did:key : le DID EST la clé publique — aucun registre externe.
VC      : JSON-LD signé, vérifiable par n'importe qui.
"""

import base64, hashlib, json, os, time
from datetime import datetime, timedelta, timezone

import base58
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.redis_client import get_redis

settings = get_settings()
logger   = get_logger("did-service")

ED25519_PREFIX = bytes([0xed, 0x01])   # multicodec Ed25519


# ── Génération DID ─────────────────────────────────────────────────────

def _pub_to_did(pub_key: Ed25519PublicKey) -> str:
    raw = pub_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "did:key:z" + base58.b58encode(ED25519_PREFIX + raw).decode()


def _did_to_pub_bytes(did: str) -> bytes:
    return base58.b58decode(did.replace("did:key:z", ""))[2:]


def generate_did_keypair(user_id: str) -> dict:
    priv = Ed25519PrivateKey.generate()
    pub  = priv.public_key()
    did  = _pub_to_did(pub)
    return {
        "did":             did,
        "private_key_hex": priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex(),
        "public_key_hex":  pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
        "key_id":          f"{did}#{did.split(':')[-1]}",
        "method":          "did:key",
        "curve":           "Ed25519",
        "warning":         "Clé privée : stocker dans secure enclave — JAMAIS côté serveur",
    }


# ── DID Document W3C ──────────────────────────────────────────────────

def resolve_did_document(did: str) -> dict:
    if not did.startswith("did:key:z"):
        raise ValueError(f"Format DID invalide: {did}")
    pub_bytes = _did_to_pub_bytes(did)
    pub_b64   = base64.urlsafe_b64encode(pub_bytes).rstrip(b"=").decode()
    key_id    = f"{did}#{did.split(':')[-1]}"
    return {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1"],
        "id": did,
        "verificationMethod": [{
            "id": key_id, "type": "Ed25519VerificationKey2020",
            "controller": did,
            "publicKeyMultibase": f"z{base58.b58encode(ED25519_PREFIX + pub_bytes).decode()}",
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": pub_b64},
        }],
        "authentication":         [key_id],
        "assertionMethod":        [key_id],
        "keyAgreement":           [key_id],
        "capabilityInvocation":   [key_id],
        "capabilityDelegation":   [key_id],
    }


# ── Verifiable Credentials ─────────────────────────────────────────────

def issue_verifiable_credential(issuer_did: str, issuer_priv_hex: str,
                                 subject_did: str, claims: dict,
                                 validity_hours: int = 24) -> dict:
    now  = datetime.now(timezone.utc)
    exp  = now + timedelta(hours=validity_hours)
    cid  = "urn:uuid:" + hashlib.sha256(f"{issuer_did}{subject_did}{now.isoformat()}".encode()).hexdigest()[:32]
    cred = {
        "@context":        ["https://www.w3.org/2018/credentials/v1", "https://esim.tn/credentials/v1"],
        "id":              cid,
        "type":            ["VerifiableCredential", "EsimSecurityCredential"],
        "issuer":          issuer_did,
        "issuanceDate":    now.isoformat(),
        "expirationDate":  exp.isoformat(),
        "credentialSubject": {"id": subject_did, **claims},
    }
    priv      = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(issuer_priv_hex))
    canonical = json.dumps(cred, sort_keys=True, separators=(",", ":")).encode()
    sig_b64   = base64.urlsafe_b64encode(priv.sign(canonical)).rstrip(b"=").decode()
    cred["proof"] = {
        "type":               "Ed25519Signature2020",
        "created":            now.isoformat(),
        "verificationMethod": f"{issuer_did}#{issuer_did.split(':')[-1]}",
        "proofPurpose":       "assertionMethod",
        "jws":                sig_b64,
    }
    logger.info("vc_issued", issuer=issuer_did[:30], subject=subject_did[:30])
    return cred


def verify_credential(cred: dict) -> dict:
    try:
        proof   = cred.get("proof", {})
        jws     = proof.get("jws")
        if not jws:
            return {"valid": False, "reason": "Pas de signature JWS"}
        issuer_did = cred.get("issuer", "")
        if not issuer_did.startswith("did:key:"):
            return {"valid": False, "reason": "Méthode DID non supportée"}
        pub_key    = Ed25519PublicKey.from_public_bytes(_did_to_pub_bytes(issuer_did))
        no_proof   = {k: v for k, v in cred.items() if k != "proof"}
        canonical  = json.dumps(no_proof, sort_keys=True, separators=(",", ":")).encode()
        sig_bytes  = base64.urlsafe_b64decode(jws + "==")
        pub_key.verify(sig_bytes, canonical)
        exp_str = cred.get("expirationDate")
        if exp_str and datetime.now(timezone.utc) > datetime.fromisoformat(exp_str.replace("Z", "+00:00")):
            return {"valid": False, "reason": "Credential expiré"}
        return {"valid": True, "reason": "Signature Ed25519 valide", "issuer": issuer_did,
                "subject": cred.get("credentialSubject", {}).get("id", "")}
    except InvalidSignature:
        return {"valid": False, "reason": "Signature invalide — credential falsifié"}
    except Exception as exc:
        return {"valid": False, "reason": str(exc)}


# ── Registry Redis ─────────────────────────────────────────────────────

async def register_did(user_id: str, did: str, pub_hex: str) -> bool:
    redis = await get_redis()
    await redis.hset(f"did:registry:{user_id}", mapping={
        "did": did, "public_key_hex": pub_hex,
        "registered_at": datetime.now(timezone.utc).isoformat(),
    })
    return True


async def resolve_user_did(user_id: str) -> dict | None:
    redis  = await get_redis()
    result = await redis.hgetall(f"did:registry:{user_id}")
    return result or None


async def generate_did_challenge(user_id: str) -> str:
    redis = await get_redis()
    nonce = f"{user_id}:{int(time.time())}:{hashlib.sha256(os.urandom(16)).hexdigest()[:16]}"
    await redis.setex(f"did:challenge:{user_id}", 300, nonce)
    return nonce


async def authenticate_with_did(user_id: str, did: str, signed_b64: str, challenge: str) -> dict:
    """
    Authentification DID via signature Ed25519.

    signed_challenge accepte :
      - Signature Ed25519 en base64url (mode production)
      - Cle privee hex de 64 chars (mode demo/test Swagger)
    """
    redis = await get_redis()

    # 1. Verifier DID enregistre
    registered = await resolve_user_did(user_id)
    if not registered or registered.get("did") != did:
        return {"authenticated": False, "reason": "DID non enregistre pour cet utilisateur"}

    # 2. Verifier challenge valide
    stored = await redis.get(f"did:challenge:{user_id}")
    if not stored or stored != challenge:
        return {"authenticated": False, "reason": "Challenge invalide ou expire"}

    await redis.delete(f"did:challenge:{user_id}")  # usage unique

    pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(registered["public_key_hex"]))

    # 3a. Mode DEMO : signed_challenge = cle privee hex (64 chars)
    #     Le serveur signe lui-meme le challenge avec la cle privee fournie
    #     et verifie que la cle publique correspond
    if len(signed_b64.replace("0x", "")) == 64 and all(c in "0123456789abcdefABCDEF" for c in signed_b64.replace("0x", "")):
        try:
            priv_hex = signed_b64.replace("0x", "")
            priv_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
            # Verifier que la cle privee correspond a la cle publique enregistree
            derived_pub = priv_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ).hex()
            if derived_pub != registered["public_key_hex"]:
                return {"authenticated": False, "reason": "Cle privee ne correspond pas au DID enregistre"}
            # Signer le challenge cote serveur pour la demo
            sig = priv_key.sign(challenge.encode())
            # Verifier immediatement
            pub_key.verify(sig, challenge.encode())
            logger.info("did_auth_success_demo", user_id=user_id)
            return {
                "authenticated": True,
                "did":           did,
                "method":        "passwordless-demo",
                "reason":        "Signature Ed25519 valide (mode demo — en prod signer cote client)",
                "note":          "En production : signer le challenge avec la cle privee cote client uniquement",
            }
        except Exception as exc:
            return {"authenticated": False, "reason": f"Erreur mode demo : {exc}"}

    # 3b. Mode PRODUCTION : signed_challenge = signature Ed25519 base64url
    try:
        sig_bytes = base64.urlsafe_b64decode(signed_b64 + "==")
        pub_key.verify(sig_bytes, challenge.encode())
        logger.info("did_auth_success", user_id=user_id)
        return {
            "authenticated": True,
            "did":           did,
            "method":        "passwordless",
            "reason":        "Signature Ed25519 valide",
        }
    except InvalidSignature:
        return {"authenticated": False, "reason": "Signature invalide"}
    except Exception as exc:
        return {"authenticated": False, "reason": f"Erreur verification : {exc}"}
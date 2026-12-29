"""Keycloak IAM — RBAC + ABAC."""
import httpx
from app.core.config import get_settings
from app.core.logging import get_logger

settings = get_settings()
logger   = get_logger("keycloak")

ABAC_RULES = {
    "buy_esim":      {"role": "user",     "kyc": 1},
    "migration_sim": {"role": "user",     "kyc": 2},
    "sign_contract": {"role": "user",     "kyc": 2},
    "admin_panel":   {"role": "admin",    "kyc": 3},
    "view_reports":  {"role": "operator", "kyc": 1},
}


async def _admin_token() -> str:
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(f"{settings.keycloak_url}/realms/master/protocol/openid-connect/token",
            data={"grant_type":"password","client_id":"admin-cli",
                  "username":settings.keycloak_admin_user,"password":settings.keycloak_admin_pass})
        r.raise_for_status()
        return r.json()["access_token"]


async def create_user(user_id: str, email: str, phone: str|None=None, kyc_level: int=1, risk_tier: str="standard", country: str="TN") -> dict:
    try:
        token = await _admin_token()
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(f"{settings.keycloak_url}/admin/realms/{settings.keycloak_realm}/users",
                headers={"Authorization": f"Bearer {token}"},
                json={"username": user_id, "email": email, "enabled": True,
                      "attributes": {"kyc_level":[str(kyc_level)],"risk_tier":[risk_tier],"country":[country],
                                     "phone":[phone] if phone else []}})
        if r.status_code == 201: return {"created": True, "user_id": user_id}
        if r.status_code == 409: return {"created": False, "reason": "Utilisateur déjà existant"}
        return {"created": False, "reason": r.text}
    except httpx.ConnectError:
        return {"created": False, "reason": "Keycloak non disponible — mode dégradé"}


async def validate_token(token: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.post(
                f"{settings.keycloak_url}/realms/{settings.keycloak_realm}/protocol/openid-connect/token/introspect",
                data={"token":token,"client_id":settings.keycloak_client_id,"client_secret":settings.keycloak_client_secret})
            r.raise_for_status()
            d = r.json()
        if not d.get("active"): return {"valid": False, "reason": "Token inactif"}
        attrs = d.get("attributes", {})
        return {"valid": True, "user_id": d.get("preferred_username"), "email": d.get("email"),
                "roles": d.get("realm_access",{}).get("roles",[]),
                "kyc_level": int(attrs.get("kyc_level",[1])[0]),
                "risk_tier": attrs.get("risk_tier",["standard"])[0],
                "country":   attrs.get("country",["??"])[0]}
    except httpx.ConnectError:
        return {"valid": False, "reason": "Keycloak non disponible"}


def check_abac(user_claims: dict, action: str) -> dict:
    rule = ABAC_RULES.get(action.lower())
    if not rule: return {"authorized": True, "reason": "Aucune règle ABAC"}
    roles   = user_claims.get("roles", [])
    kyc     = user_claims.get("kyc_level", 0)
    tier    = user_claims.get("risk_tier", "standard")
    if rule["role"] not in roles and "admin" not in roles:
        return {"authorized": False, "reason": f"Rôle requis: {rule['role']}"}
    if kyc < rule["kyc"]:
        return {"authorized": False, "reason": f"KYC requis: {rule['kyc']}, actuel: {kyc}"}
    if action.lower() in {"sign_contract","migration_sim"} and tier == "high":
        return {"authorized": False, "reason": "Profil high-risk — action critique refusée"}
    return {"authorized": True, "reason": f"RBAC + ABAC validés pour {action}"}

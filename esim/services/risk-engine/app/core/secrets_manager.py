"""
Gestionnaire de secrets — Vault (HashiCorp) ou AWS Secrets Manager.

En production, les secrets (JWT_SECRET_KEY, etc.) ne doivent jamais
être stockés dans des fichiers .env ou des variables d'environnement
en clair. Ce module les récupère depuis un gestionnaire de secrets sécurisé.

Priorité de résolution :
  1. HashiCorp Vault       (si VAULT_ADDR est défini)
  2. AWS Secrets Manager   (si AWS_SECRET_NAME est défini)
  3. Variables d'env       (fallback dev/test uniquement)
"""

import os
from app.core.logging import get_logger

logger = get_logger("secrets-manager")


# ═══════════════════════════════════════════════════════════════════════════
# VAULT — HashiCorp
# ═══════════════════════════════════════════════════════════════════════════

async def get_secret_from_vault(secret_path: str) -> dict:
    """
    Récupère un secret depuis HashiCorp Vault via l'API KV v2.

    Configuration requise dans .env :
        VAULT_ADDR=https://vault.internal:8200
        VAULT_TOKEN=hvs.XXXX   (ou utiliser AppRole / Kubernetes auth)

    Exemple de secret stocké dans Vault :
        vault kv put secret/risk-engine jwt_secret_key=xxx biometric_min_score=0.90
    """
    try:
        import httpx

        vault_addr  = os.getenv("VAULT_ADDR")
        vault_token = os.getenv("VAULT_TOKEN")

        if not vault_addr or not vault_token:
            return {}

        url = f"{vault_addr}/v1/secret/data/{secret_path}"
        async with httpx.AsyncClient() as client:
            response = await client.get(
                url,
                headers={"X-Vault-Token": vault_token},
                timeout=5.0,
            )
            response.raise_for_status()
            data = response.json()
            logger.info("secret_loaded_from_vault", path=secret_path)
            return data.get("data", {}).get("data", {})

    except Exception as exc:
        logger.warning("vault_unavailable", error=str(exc))
        return {}


# ═══════════════════════════════════════════════════════════════════════════
# AWS SECRETS MANAGER
# ═══════════════════════════════════════════════════════════════════════════

async def get_secret_from_aws(secret_name: str) -> dict:
    """
    Récupère un secret depuis AWS Secrets Manager.

    Configuration requise :
        AWS_SECRET_NAME=risk-engine/production
        AWS_REGION=eu-west-1
        (credentials via IAM Role ou AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)
    """
    try:
        import json
        import boto3
        from botocore.exceptions import ClientError

        region      = os.getenv("AWS_REGION", "eu-west-1")
        secret_name = os.getenv("AWS_SECRET_NAME", secret_name)

        if not secret_name:
            return {}

        client   = boto3.client("secretsmanager", region_name=region)
        response = client.get_secret_value(SecretId=secret_name)
        secrets  = json.loads(response["SecretString"])
        logger.info("secret_loaded_from_aws", secret_name=secret_name)
        return secrets

    except Exception as exc:
        logger.warning("aws_secrets_unavailable", error=str(exc))
        return {}


# ═══════════════════════════════════════════════════════════════════════════
# RÉSOLUTION AUTOMATIQUE
# ═══════════════════════════════════════════════════════════════════════════

async def resolve_jwt_secret() -> str:
    """
    Résout la clé JWT dans cet ordre :
      1. Vault  →  2. AWS  →  3. Variable d'environnement (fallback)
    """
    # 1. Vault
    if os.getenv("VAULT_ADDR"):
        secrets = await get_secret_from_vault("risk-engine")
        if secrets.get("jwt_secret_key"):
            logger.info("jwt_secret_source", source="vault")
            return secrets["jwt_secret_key"]

    # 2. AWS Secrets Manager
    if os.getenv("AWS_SECRET_NAME"):
        secrets = await get_secret_from_aws("risk-engine/production")
        if secrets.get("JWT_SECRET_KEY"):
            logger.info("jwt_secret_source", source="aws_secrets_manager")
            return secrets["JWT_SECRET_KEY"]

    # 3. Fallback : variable d'environnement
    secret = os.getenv("JWT_SECRET_KEY", "")
    if secret == "":
        logger.warning(
            "jwt_secret_insecure",
            detail="Clé JWT par défaut utilisée — À CHANGER EN PRODUCTION",
        )
    else:
        logger.info("jwt_secret_source", source="environment_variable")
    return secret

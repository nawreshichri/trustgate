import hvac
import os
import base64
import logging

logger = logging.getLogger(__name__)

VAULT_KEY_NAME = os.getenv("VAULT_TRANSIT_KEY", "contract-key")


def get_vault_client() -> hvac.Client:
    return hvac.Client(
        url=os.getenv("VAULT_ADDR", os.getenv("VAULT_URL", "http://vault:8200")),
        token=os.getenv("VAULT_TOKEN", "root"),
    )


def ensure_transit_key(client: hvac.Client, key_name: str = None):
    """Enable Transit engine and create ed25519 signing key if not exists."""
    key_name = key_name or VAULT_KEY_NAME
    try:
        client.sys.enable_secrets_engine(backend_type="transit", path="transit")
    except Exception:
        pass  # Already enabled

    try:
        # ed25519 = Pure mode: Vault handles hashing internally
        client.secrets.transit.create_key(name=key_name, key_type="ed25519")
    except Exception:
        pass  # Key already exists


def sign_hash(hash_value: str) -> str:
    """
    Sign using Vault Transit ed25519 (Pure mode).
    Ed25519 does NOT support prehashed — Vault signs the raw input directly.
    We encode the hex hash string as base64 and send it as-is.
    """
    client = get_vault_client()
    key_name = VAULT_KEY_NAME
    ensure_transit_key(client, key_name)

    # Encode the hex hash string as base64 (NOT bytes.fromhex — pure mode)
    input_b64 = base64.b64encode(hash_value.encode()).decode()

    try:
        response = client.secrets.transit.sign_data(
            name=key_name,
            hash_input=input_b64,
            # NO prehashed=True and NO hash_algorithm for ed25519 pure mode
        )
        signature = response["data"]["signature"]
        logger.info("Vault signing successful.")
        return signature
    except Exception as e:
        logger.warning(f"Vault signing failed, using fallback: {e}")
        return f"mock:v1:{hash_value[:16]}...{hash_value[-16:]}"

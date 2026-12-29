from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # ── JWT ──────────────────────────────────────────────────────────────
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"

    # ── Redis ────────────────────────────────────────────────────────────
    redis_url: str = "redis://localhost:6379/0"
    kafka_bootstrap_servers: str = "kafka:9092"

    # ── Seuils de risque par action ──────────────────────────────────────
    threshold_read: float = 0.30        # Lecture contrat   — faible
    threshold_buy_esim: float = 0.65    # Achat eSIM        — élevé
    threshold_migration: float = 0.70   # Migration SIM     — élevé
    threshold_signature: float = 0.85   # Signature contrat — critique

    # ── Biométrie ────────────────────────────────────────────────────────
    biometric_min_score: float = 0.90

    # ── Least Privilege : services autorisés ─────────────────────────────
    allowed_service_ids: str = (
        "api-gateway,biometric-service,payment-service,"
        "nlp-service,signature-service"
    )

    # ── Blocage de compte ────────────────────────────────────────────────
    account_block_ttl_seconds: int = 86_400   # 24 h par défaut

    # ── App ──────────────────────────────────────────────────────────────
    log_level: str = "INFO"
    environment: str = "production"

    # ── Email / SMTP ─────────────────────────────────────────────────────
    smtp_host: str     = "mailhog"
    smtp_port: int     = 1025
    smtp_user: str     = ""
    smtp_password: str = ""
    smtp_from: str     = "security@esim-platform.tn"
    smtp_tls: bool     = False
    # Mapping user_id→email : "usr_001:alice@ex.com,usr_002:bob@ex.com"
    user_email_map: str = ""

    model_config = {"env_file": ".env"}

    @property
    def allowed_services(self) -> list[str]:
        return [s.strip() for s in self.allowed_service_ids.split(",")]


@lru_cache()
def get_settings() -> Settings:
    return Settings()

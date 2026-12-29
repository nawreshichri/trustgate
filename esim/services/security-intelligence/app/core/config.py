from functools import lru_cache
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    service_name: str = "security-intelligence"
    environment: str  = "production"
    log_level: str    = "INFO"
    port: int         = 8001
    redis_url: str    = "redis://redis:6379/1"
    keycloak_url: str           = "http://keycloak:8080"
    keycloak_realm: str         = "esim"
    keycloak_client_id: str     = "security-intel"
    keycloak_client_secret: str = ""
    keycloak_admin_user: str    = "admin"
    keycloak_admin_pass: str    = "admin"
    abuseipdb_api_key: str   = ""
    virustotal_api_key: str  = ""
    threat_cache_ttl: int    = 3600
    ip_abuse_threshold: int  = 50
    device_cache_ttl: int    = 86400
    max_devices_per_user: int = 10
    behaviour_window_seconds: int  = 3600
    max_actions_per_window: int    = 100
    anomaly_score_threshold: float = 0.70
    did_method: str        = "did:key"
    vc_validity_hours: int = 24
    zkp_challenge_ttl: int = 300
    jwt_secret_key: str = ""
    jwt_algorithm: str  = "HS256"
    model_config = {"env_file": ".env"}

@lru_cache()
def get_settings() -> Settings:
    return Settings()

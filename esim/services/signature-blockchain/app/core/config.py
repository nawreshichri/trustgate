from functools import lru_cache
from pydantic_settings import BaseSettings
class Settings(BaseSettings):
    database_url:str="postgresql://esim:password@postgres:5432/esim_audit"
    vault_url:str="http://vault:8200"; vault_token:str="dev-root-token"
    vault_transit_key:str="esim-signing-key"
    infura_project_id:str=""; ethereum_network:str="sepolia"
    contract_address:str="0x0000000000000000000000000000000000000000"
    deployer_address:str="0x0000000000000000000000000000000000000000"
    kafka_bootstrap:str="kafka:9092"
    model_config={"env_file":".env"}
@lru_cache()
def get_settings(): return Settings()

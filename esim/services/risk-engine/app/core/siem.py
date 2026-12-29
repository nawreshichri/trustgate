"""
Intégration SIEM — Elastic / Splunk.

Envoie les événements de sécurité critiques vers un SIEM en temps réel.
Les événements sont aussi écrits dans les logs locaux (structlog) comme
fallback garanti.

Événements envoyés au SIEM :
  - account_blocked       → compte bloqué (CRITICAL)
  - hard_block_triggered  → hard block détecté
  - jwt_invalid           → tentative avec token invalide
  - service_not_allowed   → service non autorisé
  - token_revoked         → token révoqué utilisé
  - impossible_travel     → déplacement impossible détecté
"""

import asyncio
import os
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.logging import get_logger

logger = get_logger("siem")

# ── Configuration SIEM (depuis variables d'environnement) ─────────────────
ELASTIC_URL   = os.getenv("ELASTIC_URL")          # ex: https://elastic:9200
ELASTIC_INDEX = os.getenv("ELASTIC_INDEX", "risk-engine-events")
ELASTIC_TOKEN = os.getenv("ELASTIC_API_KEY")

SPLUNK_URL   = os.getenv("SPLUNK_HEC_URL")        # ex: https://splunk:8088/services/collector
SPLUNK_TOKEN = os.getenv("SPLUNK_HEC_TOKEN")


# ═══════════════════════════════════════════════════════════════════════════
# ELASTIC
# ═══════════════════════════════════════════════════════════════════════════

async def send_to_elastic(event: dict) -> bool:
    """Envoie un événement vers Elasticsearch via l'API REST."""
    if not ELASTIC_URL or not ELASTIC_TOKEN:
        return False
    try:
        url = f"{ELASTIC_URL}/{ELASTIC_INDEX}/_doc"
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                url,
                json=event,
                headers={
                    "Authorization": f"ApiKey {ELASTIC_TOKEN}",
                    "Content-Type": "application/json",
                },
                timeout=3.0,
            )
            return resp.status_code in (200, 201)
    except Exception as exc:
        logger.warning("elastic_send_failed", error=str(exc))
        return False


# ═══════════════════════════════════════════════════════════════════════════
# SPLUNK HEC (HTTP Event Collector)
# ═══════════════════════════════════════════════════════════════════════════

async def send_to_splunk(event: dict) -> bool:
    """Envoie un événement vers Splunk via HEC."""
    if not SPLUNK_URL or not SPLUNK_TOKEN:
        return False
    try:
        payload = {"event": event, "sourcetype": "risk_engine", "index": "security"}
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                SPLUNK_URL,
                json=payload,
                headers={"Authorization": f"Splunk {SPLUNK_TOKEN}"},
                timeout=3.0,
            )
            return resp.status_code == 200
    except Exception as exc:
        logger.warning("splunk_send_failed", error=str(exc))
        return False


# ═══════════════════════════════════════════════════════════════════════════
# POINT D'ENTRÉE PRINCIPAL
# ═══════════════════════════════════════════════════════════════════════════

async def emit_security_event(
    event_type: str,
    severity: str,           # LOW | MEDIUM | HIGH | CRITICAL
    user_id: str = None,
    details: dict[str, Any] = None,
) -> None:
    """
    Émet un événement de sécurité vers le SIEM configuré.
    Toujours loggué localement en fallback.

    Args:
        event_type : identifiant de l'événement (ex: account_blocked)
        severity   : niveau de sévérité
        user_id    : utilisateur concerné
        details    : données supplémentaires
    """
    event = {
        "@timestamp"  : datetime.now(timezone.utc).isoformat(),
        "event_type"  : event_type,
        "severity"    : severity,
        "service"     : "central-risk-engine",
        "user_id"     : user_id,
        **(details or {}),
    }

    # Log local toujours garanti
    logger.info("siem_event", **event)

    # Envoi SIEM async (fire & forget — ne bloque pas le flux principal)
    asyncio.create_task(_dispatch(event))


async def _dispatch(event: dict) -> None:
    """Dispatch vers tous les SIEM configurés."""
    await asyncio.gather(
        send_to_elastic(event),
        send_to_splunk(event),
        return_exceptions=True,
    )


# ═══════════════════════════════════════════════════════════════════════════
# ÉVÉNEMENTS PRÉDÉFINIS
# ═══════════════════════════════════════════════════════════════════════════

async def siem_account_blocked(user_id: str, reason: str, risk_score: float):
    await emit_security_event(
        "account_blocked", "CRITICAL", user_id,
        {"reason": reason, "risk_score": risk_score},
    )

async def siem_hard_block(user_id: str, factor: str, action: str):
    await emit_security_event(
        "hard_block_triggered", "CRITICAL", user_id,
        {"factor": factor, "action": action},
    )

async def siem_invalid_token(ip: str, error: str):
    await emit_security_event(
        "jwt_invalid", "HIGH", None,
        {"ip": ip, "error": error},
    )

async def siem_unauthorized_service(service_id: str, ip: str):
    await emit_security_event(
        "service_not_allowed", "HIGH", None,
        {"service_id": service_id, "ip": ip},
    )

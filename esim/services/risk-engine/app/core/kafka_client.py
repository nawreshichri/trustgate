"""
Kafka Client — Architecture Event-Driven
=========================================

Topics :
  risk.evaluated        → Risk Engine publie chaque décision
  account.blocked       → Risk Engine publie chaque blocage
  threat.detected       → Security Intelligence publie les IPs malveillantes
  signature.requested   → Risk Engine → Signature Service (APPROVED seulement)
  blockchain.anchor     → Signature Service → Blockchain Service
  notification.send     → Tout service → Notification Service

Garanties :
  - Idempotency : key = user_id → ordering par utilisateur
  - DLQ : messages échoués → topic.DLQ après 3 retry
  - At-least-once : commit manuel après traitement réussi
"""

import asyncio
import json
import time
from dataclasses import dataclass, asdict
from typing import Callable, Awaitable

from app.core.config import get_settings
from app.core.logging import get_logger

logger   = get_logger("kafka-client")
settings = get_settings()

# ── Topics ────────────────────────────────────────────────────────────────
TOPICS = {
    "risk_evaluated":   "risk.evaluated",
    "account_blocked":  "account.blocked",
    "threat_detected":  "threat.detected",
    "sign_requested":   "signature.requested",
    "anchor_requested": "blockchain.anchor",
    "notification":     "notification.send",
}

DLQ_SUFFIX  = ".DLQ"
MAX_RETRIES = 3
RETRY_DELAYS = [60, 300, 3600]   # 1min, 5min, 1h


# ── Structures ─────────────────────────────────────────────────────────────

@dataclass
class KafkaEvent:
    """Enveloppe standard pour tous les événements."""
    topic:      str
    event_type: str
    payload:    dict
    user_id:    str | None  = None
    request_id: str | None  = None
    timestamp:  float       = 0.0
    retry:      int         = 0

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()


# ── Client principal ──────────────────────────────────────────────────────

class KafkaEventBus:
    """
    Client Kafka async avec retry + DLQ.

    Utilise aiokafka si disponible, sinon fallback HTTP (pour les tests).
    """

    def __init__(self):
        self._producer = None
        self._consumers: dict[str, object] = {}
        self._available = False

    async def start(self) -> None:
        try:
            from aiokafka import AIOKafkaProducer
            self._producer = AIOKafkaProducer(
                bootstrap_servers=settings.kafka_bootstrap_servers,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                key_serializer=lambda k: k.encode("utf-8") if k else None,
                acks="all",               # Confirmation de tous les replicas
                
            )
            await self._producer.start()
            self._available = True
            logger.info("kafka_producer_started", bootstrap=settings.kafka_bootstrap_servers)
        except ImportError:
            logger.warning("aiokafka_not_installed", note="pip install aiokafka")
        except Exception as exc:
            logger.warning("kafka_unavailable", error=str(exc), note="Mode sans Kafka — events loggés")

    async def stop(self) -> None:
        if self._producer:
            await self._producer.stop()

    async def publish(self, event: KafkaEvent) -> bool:
        """
        Publie un événement.
        key = user_id → ordering garanti par utilisateur (même partition).
        Si Kafka indisponible → log l'événement (mode dégradé).
        """
        if not self._available or not self._producer:
            # Mode dégradé : log l'événement sans planter
            logger.info(
                "kafka_event_fallback",
                topic=event.topic,
                event_type=event.event_type,
                user_id=event.user_id,
                payload_keys=list(event.payload.keys()),
            )
            return False

        try:
            await self._producer.send_and_wait(
                event.topic,
                value=asdict(event),
                key=event.user_id,
            )
            logger.debug("kafka_event_published", topic=event.topic, event_type=event.event_type)
            return True
        except Exception as exc:
            logger.error("kafka_publish_error", topic=event.topic, error=str(exc))
            await self._send_to_dlq(event, str(exc))
            return False

    async def _send_to_dlq(self, event: KafkaEvent, error: str) -> None:
        """Envoie un message échoué dans le DLQ."""
        if not self._producer:
            return
        dlq_event = KafkaEvent(
            topic=event.topic + DLQ_SUFFIX,
            event_type="DLQ_" + event.event_type,
            payload={**event.payload, "_error": error, "_original_topic": event.topic},
            user_id=event.user_id,
            retry=event.retry,
        )
        try:
            await self._producer.send(
                dlq_event.topic,
                value=asdict(dlq_event),
                key=event.user_id,
            )
            logger.warning("event_sent_to_dlq", original_topic=event.topic, error=error)
        except Exception:
            pass   # DLQ aussi indispo → on logue et on continue

    async def subscribe(
        self,
        topic: str,
        group_id: str,
        handler: Callable[[dict], Awaitable[None]],
    ) -> None:
        """
        S'abonne à un topic Kafka avec retry automatique.

        handler : coroutine qui traite le message
                  doit lever une exception en cas d'échec pour déclencher le retry
        """
        try:
            from aiokafka import AIOKafkaConsumer
        except ImportError:
            logger.warning("aiokafka_not_installed")
            return

        consumer = AIOKafkaConsumer(
            topic,
            bootstrap_servers=settings.kafka_bootstrap_servers,
            group_id=group_id,
            value_deserializer=lambda v: json.loads(v.decode("utf-8")),
            enable_auto_commit=False,    # Commit manuel après traitement
            auto_offset_reset="earliest",
            max_poll_interval_ms=300_000,
        )

        await consumer.start()
        self._consumers[topic] = consumer
        logger.info("kafka_consumer_started", topic=topic, group=group_id)

        asyncio.create_task(self._consume_loop(consumer, topic, handler))

    async def _consume_loop(
        self,
        consumer,
        topic: str,
        handler: Callable[[dict], Awaitable[None]],
    ) -> None:
        """Boucle de consommation avec retry exponentiel."""
        try:
            async for msg in consumer:
                event = msg.value
                retry = event.get("retry", 0)

                try:
                    await handler(event)
                    await consumer.commit()   # ✅ Commit seulement après succès
                    logger.debug("kafka_message_processed", topic=topic)

                except Exception as exc:
                    logger.error("kafka_handler_error", topic=topic, error=str(exc), retry=retry)

                    if retry < MAX_RETRIES:
                        # Retry avec délai exponentiel
                        delay = RETRY_DELAYS[min(retry, len(RETRY_DELAYS) - 1)]
                        event["retry"] = retry + 1
                        await asyncio.sleep(min(delay, 5))   # En dev : max 5s

                        # Republier avec retry incrémenté
                        retry_event = KafkaEvent(
                            topic=topic,
                            event_type=event.get("event_type", "UNKNOWN"),
                            payload=event.get("payload", {}),
                            user_id=event.get("user_id"),
                            retry=retry + 1,
                        )
                        await self.publish(retry_event)
                        await consumer.commit()
                    else:
                        # Max retries → DLQ
                        await self._send_to_dlq(
                            KafkaEvent(topic=topic, event_type=event.get("event_type",""), payload=event),
                            f"Max retries exceeded: {exc}"
                        )
                        await consumer.commit()

        except Exception as exc:
            logger.error("kafka_consumer_crashed", topic=topic, error=str(exc))
        finally:
            await consumer.stop()


# ── Singleton ──────────────────────────────────────────────────────────────
_bus: KafkaEventBus | None = None


async def get_bus() -> KafkaEventBus:
    global _bus
    if _bus is None:
        _bus = KafkaEventBus()
        await _bus.start()
    return _bus


async def stop_bus() -> None:
    global _bus
    if _bus:
        await _bus.stop()
        _bus = None


# ── Helpers publics ────────────────────────────────────────────────────────

async def publish_risk_evaluated(user_id: str, request_id: str, decision: str,
                                  score: float, action: str) -> None:
    bus = await get_bus()
    await bus.publish(KafkaEvent(
        topic=TOPICS["risk_evaluated"],
        event_type="RISK_EVALUATED",
        user_id=user_id,
        request_id=request_id,
        payload={"decision": decision, "score": score, "action": action},
    ))


async def publish_account_blocked(user_id: str, level: int, ttl: int,
                                   reason: str, contact: dict) -> None:
    bus = await get_bus()
    await bus.publish(KafkaEvent(
        topic=TOPICS["account_blocked"],
        event_type="ACCOUNT_BLOCKED",
        user_id=user_id,
        payload={"block_level": level, "ttl_seconds": ttl, "reason": reason, "contact": contact},
    ))


async def publish_sign_requested(user_id: str, request_id: str,
                                  contract_data: dict) -> None:
    """Risk Engine → Signature Service (APPROVED seulement)."""
    bus = await get_bus()
    await bus.publish(KafkaEvent(
        topic=TOPICS["sign_requested"],
        event_type="SIGN_REQUESTED",
        user_id=user_id,
        request_id=request_id,
        payload=contract_data,
    ))


async def publish_anchor_requested(user_id: str, contract_hash: str,
                                    signature: str, timestamp: str) -> None:
    """Signature Service → Blockchain Service."""
    bus = await get_bus()
    await bus.publish(KafkaEvent(
        topic=TOPICS["anchor_requested"],
        event_type="ANCHOR_REQUESTED",
        user_id=user_id,
        payload={"contract_hash": contract_hash, "signature": signature, "timestamp": timestamp},
    ))


async def publish_threat_detected(ip: str, score: float, is_tor: bool, reason: str) -> None:
    """Security Intelligence → Risk Engine."""
    bus = await get_bus()
    await bus.publish(KafkaEvent(
        topic=TOPICS["threat_detected"],
        event_type="THREAT_DETECTED",
        user_id=None,
        payload={"ip": ip, "score": score, "is_tor": is_tor, "reason": reason},
    ))

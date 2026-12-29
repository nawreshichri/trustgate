import psycopg2
import os
import logging
from contextlib import contextmanager
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS signed_ (
    id              SERIAL PRIMARY KEY,
    user_id         VARCHAR(64)  NOT NULL,
    contract_id     VARCHAR(64)  NOT NULL UNIQUE,
    isim_id         VARCHAR(64),
    nom             VARCHAR(128),
    prenom          VARCHAR(128),
    email           VARCHAR(256),
    contract_hash   CHAR(64)     NOT NULL,
    signature       TEXT         NOT NULL,
    merkle_root     CHAR(64),
    tx_hash         VARCHAR(128),
    signed_at       TIMESTAMPTZ  DEFAULT NOW()
);
"""


def _get_db_params() -> dict:
    """Support both DATABASE_URL and individual env vars."""
    database_url = os.getenv("DATABASE_URL", "")
    if database_url:
        parsed = urlparse(database_url)
        return {
            "host":     parsed.hostname or "postgres",
            "port":     parsed.port or 5432,
            "database": parsed.path.lstrip("/"),
            "user":     parsed.username or "esim",
            "password": parsed.password or "password",
        }
    return {
        "host":     os.getenv("POSTGRES_HOST", "postgres"),
        "port":     int(os.getenv("POSTGRES_PORT", "5432")),
        "database": os.getenv("POSTGRES_DB", "esim_audit"),
        "user":     os.getenv("POSTGRES_USER", "esim"),
        "password": os.getenv("POSTGRES_PASSWORD", "password"),
    }


def connect():
    params = _get_db_params()
    return psycopg2.connect(**params, connect_timeout=5)


@contextmanager
def get_conn():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create tables if they don't exist."""
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(CREATE_TABLE_SQL)
        logger.info("Database initialized.")
    except Exception as e:
        logger.warning(f"DB init skipped (not available): {e}")


def save_contract_record(
    user_id: str,
    contract_id: str,
    isim_id: str,
    nom: str,
    prenom: str,
    email: str,
    contract_hash: str,
    signature: str,
    merkle_root: str,
    tx_hash: str,
):
    """Persist a signed contract record."""
    sql = """
        INSERT INTO signed_
            (user_id, contract_id, isim_id, nom, prenom, email,
             contract_hash, signature, merkle_root, tx_hash)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (contract_id) DO NOTHING;
    """
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (
                    user_id, contract_id, isim_id, nom, prenom, email,
                    contract_hash, signature, merkle_root, tx_hash,
                ))
    except Exception as e:
        logger.warning(f"DB insert skipped: {e}")

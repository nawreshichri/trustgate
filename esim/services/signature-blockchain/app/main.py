from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from contextlib import asynccontextmanager
import os
import tempfile
import logging

from app.models import Contract
from app.pdf_generator import generate_pdf
from app.crypto import sha256_file
from app.vault_client import sign_hash
from app.merkle import merkle_root
from app.blockchain import store_root
from app.database import init_db, save_contract_record

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

PDF_DIR = os.environ.get("PDF_DIR", tempfile.gettempdir())
os.makedirs(PDF_DIR, exist_ok=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"PDF storage directory: {PDF_DIR}")
    init_db()
    yield


app = FastAPI(
    title="Signature & Blockchain Microservice",
    description=(
        "Signature numerique + ancrage blockchain des contrats telecom. "
        "PDF → SHA-256 → Vault ed25519 → Merkle Tree → Ethereum → PostgreSQL."
    ),
    version="1.0.0",
    lifespan=lifespan,
)


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/v1/health", tags=["Health"])
@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok", "service": "signature-blockchain"}


@app.get("/", tags=["Health"])
def root():
    return {"status": "ok", "message": "Signature & Blockchain Microservice Running"}


# ── Signature pipeline ────────────────────────────────────────────────────────

@app.post("/v1//sign", tags=["Contracts"])
@app.post("//sign", tags=["Contracts"])
def sign_contract(contract: Contract):
    """
    Pipeline complet de signature :
    1. Génération PDF
    2. Hash SHA-256
    3. Signature Vault ed25519
    4. Racine Merkle
    5. Ancrage Ethereum
    6. Persistance PostgreSQL
    """
    data = contract.model_dump()
    pdf_path = os.path.join(PDF_DIR, f"{contract.contract_id}.pdf")
    logger.info(f"PDF will be written to: {pdf_path}")

    # 1 — Génération PDF
    try:
        generate_pdf(data, pdf_path)
        if not os.path.exists(pdf_path):
            raise RuntimeError(f"PDF was not created at {pdf_path}")
        logger.info(f"PDF generated successfully ({os.path.getsize(pdf_path)} bytes)")
    except Exception as e:
        logger.error(f"PDF generation error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {e}")

    # 2 — Hash SHA-256
    try:
        contract_hash = sha256_file(pdf_path)
        logger.info(f"Contract hash: {contract_hash}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Hashing failed: {e}")

    # 3 — Signature Vault
    try:
        signature = sign_hash(contract_hash)
        logger.info(f"Signature obtained: {signature[:40]}...")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Signing failed: {e}")

    # 4 — Merkle root
    merkle = merkle_root([contract_hash])

    # 5 — Ancrage blockchain (non-fatal)
    try:
        tx_hash = store_root(merkle)
        logger.info(f"TX Hash: {tx_hash}")
    except Exception as e:
        logger.warning(f"Blockchain anchoring failed (non-fatal): {e}")
        tx_hash = "unavailable"

    # 6 — Persistance DB (non-fatal)
    save_contract_record(
        user_id=contract.user_id,
        contract_id=contract.contract_id,
        isim_id=contract.isim_id,
        nom=contract.nom,
        prenom=contract.prenom,
        email=contract.email,
        contract_hash=contract_hash,
        signature=signature,
        merkle_root=merkle,
        tx_hash=tx_hash,
    )

    return {
        "contract_id":   contract.contract_id,
        "contract_hash": contract_hash,
        "signature":     signature,
        "merkle_root":   merkle,
        "tx_hash":       tx_hash,
        "pdf_download":  f"/v1//{contract.contract_id}/pdf",
    }


@app.get("/v1//{contract_id}/pdf", tags=["Contracts"])
@app.get("//{contract_id}/pdf", tags=["Contracts"])
def download_pdf(contract_id: str):
    """Télécharger le PDF signé."""
    pdf_path = os.path.join(PDF_DIR, f"{contract_id}.pdf")
    if not os.path.exists(pdf_path):
        raise HTTPException(
            status_code=404,
            detail=f"PDF non trouvé pour '{contract_id}'. Appelez POST /v1//sign d'abord."
        )
    return FileResponse(pdf_path, media_type="application/pdf", filename=f"{contract_id}.pdf")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8001, reload=True)

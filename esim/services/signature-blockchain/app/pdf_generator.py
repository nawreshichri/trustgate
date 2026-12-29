from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
import datetime
import os


def generate_pdf(contract: dict, path: str):
    # Ensure the output directory exists
    dir_name = os.path.dirname(path)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)

    c = canvas.Canvas(path, pagesize=A4)
    width, height = A4

    # ─── Header ───────────────────────────────────────────────
    c.setFillColor(colors.HexColor("#1a1a2e"))
    c.rect(0, height - 80, width, 80, fill=True, stroke=False)

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 22)
    c.drawCentredString(width / 2, height - 45, "CONTRACT AGREEMENT")
    c.setFont("Helvetica", 10)
    c.drawCentredString(width / 2, height - 62, "Digital Signature Platform — Secured & Immutable")

    # ─── Reference box ────────────────────────────────────────
    c.setFillColor(colors.HexColor("#f0f4ff"))
    c.roundRect(40, height - 130, width - 80, 40, 6, fill=True, stroke=False)
    c.setFillColor(colors.HexColor("#1a1a2e"))
    c.setFont("Helvetica-Bold", 9)
    c.drawString(55, height - 106, f"Contract ID: {contract.get('contract_id', 'N/A')}")
    c.drawString(55, height - 118, f"Date: {contract.get('date_contrat', 'N/A')}   |   ISIM ID: {contract.get('isim_id', 'N/A')}")
    c.setFont("Helvetica", 9)
    c.setFillColor(colors.HexColor("#555555"))
    c.drawRightString(width - 55, height - 106, f"User ID: {contract.get('user_id', 'N/A')}")

    # ─── Section: Subscriber Info ─────────────────────────────
    y = height - 165
    _section_title(c, "SUBSCRIBER INFORMATION", 40, y, width)
    y -= 25

    fields_subscriber = [
        ("Last Name (Nom)", contract.get("nom", "")),
        ("First Name (Prénom)", contract.get("prenom", "")),
        ("Date of Birth", contract.get("date_naissance", "")),
        ("CIN", contract.get("cin", "")),
        ("Phone", contract.get("telephone", "")),
        ("Email", contract.get("email", "")),
    ]
    y = _field_table(c, fields_subscriber, y, width)

    # ─── Section: Contract Details ────────────────────────────
    y -= 15
    _section_title(c, "CONTRACT DETAILS", 40, y, width)
    y -= 25

    fields_contract = [
        ("Contract Type", contract.get("type_contrat", "")),
        ("Offer Type", contract.get("type_offre", "")),
        ("Payment Method", contract.get("type_paiement", "")),
        ("Contract Date", contract.get("date_contrat", "")),
        ("iSIM Activation Date", contract.get("date_activation_isim", "")),
    ]
    y = _field_table(c, fields_contract, y, width)

    # ─── Signature block ──────────────────────────────────────
    y -= 40
    c.setStrokeColor(colors.HexColor("#cccccc"))
    c.line(40, y, width - 40, y)
    y -= 20
    c.setFont("Helvetica-Bold", 9)
    c.setFillColor(colors.HexColor("#1a1a2e"))
    c.drawString(50, y, "Subscriber Signature:")
    c.drawRightString(width - 50, y, "Authorized Representative:")
    y -= 40
    c.setStrokeColor(colors.HexColor("#aaaaaa"))
    c.line(50, y, 230, y)
    c.line(width - 230, y, width - 50, y)
    y -= 12
    c.setFont("Helvetica", 8)
    c.setFillColor(colors.HexColor("#888888"))
    c.drawString(50, y, f"{contract.get('prenom', '')} {contract.get('nom', '')}")
    c.drawRightString(width - 50, y, "Digital Signature Platform")

    # ─── Footer ───────────────────────────────────────────────
    c.setFillColor(colors.HexColor("#1a1a2e"))
    c.rect(0, 0, width, 35, fill=True, stroke=False)
    c.setFillColor(colors.white)
    c.setFont("Helvetica", 7)
    generated_at = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    c.drawCentredString(width / 2, 20, f"Generated on {generated_at} — This document is cryptographically signed and anchored on the blockchain.")
    c.drawCentredString(width / 2, 10, "Any modification invalidates the digital signature.")

    c.save()


def _section_title(c, title: str, x: float, y: float, width: float):
    c.setFillColor(colors.HexColor("#16213e"))
    c.rect(x, y - 4, width - 2 * x, 20, fill=True, stroke=False)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 9)
    c.drawString(x + 10, y + 4, title)


def _field_table(c, fields: list, y: float, width: float) -> float:
    col1_x = 50
    col2_x = 220
    row_h = 22
    alt = False

    for label, value in fields:
        if alt:
            c.setFillColor(colors.HexColor("#f7f9ff"))
            c.rect(40, y - 6, width - 80, row_h, fill=True, stroke=False)
        alt = not alt

        c.setFont("Helvetica-Bold", 8.5)
        c.setFillColor(colors.HexColor("#444444"))
        c.drawString(col1_x, y + 4, label)

        c.setFont("Helvetica", 8.5)
        c.setFillColor(colors.HexColor("#111111"))
        c.drawString(col2_x, y + 4, str(value))

        y -= row_h

    return y

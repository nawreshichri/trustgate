"""
Service de notification email — Alertes de sécurité Zero Trust.

Envoie un email au propriétaire du compte lors d'une décision critique :
  - BLOCKED     → alerte urgente + lien de déblocage MFA
  - INTERRUPTED → avertissement d'activité suspecte
  - STEP_UP     → demande de vérification supplémentaire

Utilise SMTP (MailHog en dev, SMTP réel en prod).
"""

import asyncio
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from functools import lru_cache

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger("email-notifier")


@lru_cache()
def get_email_settings():
    s = get_settings()
    return {
        "host":       s.smtp_host,
        "port":       s.smtp_port,
        "user":       s.smtp_user,
        "password":   s.smtp_password,
        "from_addr":  s.smtp_from,
        "use_tls":    s.smtp_tls,
    }


# ── Templates HTML ──────────────────────────────────────────────────────────

def _html_blocked(user_id: str, action: str, score: float, factors: list[str],
                  blocked_until: str, request_id: str) -> str:
    factors_html = "".join(f"<li>⚠️ {f}</li>" for f in factors) or "<li>Aucun facteur spécifique</li>"
    return f"""
<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8">
<style>
  body {{ font-family: Arial, sans-serif; background: #f4f4f4; padding: 20px; }}
  .card {{ background: white; border-radius: 8px; padding: 30px; max-width: 600px; margin: auto; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }}
  .badge-red {{ background: #dc3545; color: white; padding: 6px 14px; border-radius: 20px; font-weight: bold; display: inline-block; }}
  .badge-yellow {{ background: #ffc107; color: #333; padding: 6px 14px; border-radius: 20px; font-weight: bold; display: inline-block; }}
  .info-box {{ background: #fff3cd; border-left: 4px solid #ffc107; padding: 12px 16px; border-radius: 4px; margin: 16px 0; }}
  .btn {{ background: #dc3545; color: white; padding: 12px 24px; border-radius: 6px; text-decoration: none; font-weight: bold; display: inline-block; margin-top: 16px; }}
  .score-bar {{ background: #e9ecef; border-radius: 10px; height: 12px; overflow: hidden; margin: 8px 0; }}
  .score-fill {{ height: 12px; border-radius: 10px; background: linear-gradient(90deg, #ffc107, #dc3545); }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #eee; }}
  td:first-child {{ color: #666; width: 40%; }}
  footer {{ text-align: center; color: #999; font-size: 12px; margin-top: 24px; }}
</style></head>
<body><div class="card">
  <h2>🔴 Alerte de Sécurité — Compte Bloqué</h2>
  <p>Une activité suspecte a été détectée sur votre compte eSIM. Votre compte a été <strong>temporairement bloqué</strong> par mesure de sécurité.</p>

  <table>
    <tr><td>Compte</td><td><strong>{user_id}</strong></td></tr>
    <tr><td>Action tentée</td><td>{action}</td></tr>
    <tr><td>Score de risque</td><td>
      <div class="score-bar"><div class="score-fill" style="width:{int(score*100)}%"></div></div>
      <strong>{score:.2f} / 1.00</strong> — <span class="badge-red">CRITIQUE</span>
    </td></tr>
    <tr><td>Bloqué jusqu'au</td><td>{blocked_until}</td></tr>
    <tr><td>Référence</td><td><code>{request_id}</code></td></tr>
  </table>

  <div class="info-box">
    <strong>Facteurs de risque détectés :</strong>
    <ul>{factors_html}</ul>
  </div>

  <p><strong>Si c'était vous</strong>, utilisez l'application eSIM pour vérifier votre identité (FaceID + MFA) et débloquer votre compte.</p>
  <p><strong>Si ce n'était pas vous</strong>, contactez immédiatement notre support de sécurité.</p>

  <a href="http://localhost:8000/v1/risk/unblock" class="btn">🔓 Débloquer mon compte</a>

  <footer>eSIM Platform — Notification automatique de sécurité Zero Trust<br>
  Ne répondez pas à cet email. Référence : {request_id}</footer>
</div></body></html>"""


def _html_interrupted(user_id: str, action: str, score: float, factors: list[str],
                       request_id: str) -> str:
    factors_html = "".join(f"<li>⚠️ {f}</li>" for f in factors) or "<li>Comportement inhabituel détecté</li>"
    return f"""
<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8">
<style>
  body {{ font-family: Arial, sans-serif; background: #f4f4f4; padding: 20px; }}
  .card {{ background: white; border-radius: 8px; padding: 30px; max-width: 600px; margin: auto; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }}
  .badge-orange {{ background: #fd7e14; color: white; padding: 6px 14px; border-radius: 20px; font-weight: bold; }}
  .info-box {{ background: #fff3cd; border-left: 4px solid #fd7e14; padding: 12px 16px; border-radius: 4px; margin: 16px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #eee; }}
  td:first-child {{ color: #666; width: 40%; }}
  footer {{ text-align: center; color: #999; font-size: 12px; margin-top: 24px; }}
</style></head>
<body><div class="card">
  <h2>🟠 Activité Suspecte Détectée</h2>
  <p>Une tentative d'action a été <strong>interrompue</strong> sur votre compte en raison d'un risque élevé.</p>

  <table>
    <tr><td>Compte</td><td><strong>{user_id}</strong></td></tr>
    <tr><td>Action</td><td>{action}</td></tr>
    <tr><td>Score de risque</td><td><strong>{score:.2f}</strong> <span class="badge-orange">ÉLEVÉ</span></td></tr>
    <tr><td>Référence</td><td><code>{request_id}</code></td></tr>
  </table>

  <div class="info-box">
    <strong>Raisons de l'interruption :</strong>
    <ul>{factors_html}</ul>
  </div>

  <p>Si vous êtes à l'origine de cette action, réessayez depuis un réseau et appareil de confiance.</p>

  <footer>eSIM Platform — Système de sécurité Zero Trust | {request_id}</footer>
</div></body></html>"""


def _html_stepup(user_id: str, action: str, score: float, request_id: str) -> str:
    return f"""
<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8">
<style>
  body {{ font-family: Arial, sans-serif; background: #f4f4f4; padding: 20px; }}
  .card {{ background: white; border-radius: 8px; padding: 30px; max-width: 600px; margin: auto; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }}
  .badge-yellow {{ background: #ffc107; color: #333; padding: 6px 14px; border-radius: 20px; font-weight: bold; }}
  .otp-box {{ background: #e8f4fd; border: 2px dashed #0d6efd; border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0; }}
  .otp-code {{ font-size: 32px; font-weight: bold; letter-spacing: 8px; color: #0d6efd; font-family: monospace; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #eee; }}
  td:first-child {{ color: #666; width: 40%; }}
  footer {{ text-align: center; color: #999; font-size: 12px; margin-top: 24px; }}
</style></head>
<body><div class="card">
  <h2>🟡 Vérification Supplémentaire Requise</h2>
  <p>Une vérification <strong>MFA</strong> est nécessaire pour autoriser cette action.</p>

  <table>
    <tr><td>Compte</td><td><strong>{user_id}</strong></td></tr>
    <tr><td>Action</td><td>{action}</td></tr>
    <tr><td>Score de risque</td><td><strong>{score:.2f}</strong> <span class="badge-yellow">MEDIUM</span></td></tr>
  </table>

  <div class="otp-box">
    <p>Votre code de vérification MFA :</p>
    <div class="otp-code">Voir l'app</div>
    <p style="font-size:12px;color:#666;">Utilisez votre application d'authentification eSIM<br>Ce code expire dans <strong>5 minutes</strong></p>
  </div>

  <p>Si vous n'avez pas demandé cette action, ignorez cet email — votre compte est sécurisé.</p>

  <footer>eSIM Platform — Authentification Zero Trust | {request_id}</footer>
</div></body></html>"""


# ── Envoi SMTP ───────────────────────────────────────────────────────────────

def _send_email_sync(to_addr: str, subject: str, html_body: str) -> None:
    """Envoi synchrone SMTP (exécuté dans un thread)."""
    cfg = get_email_settings()
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = cfg["from_addr"]
    msg["To"]      = to_addr
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        if cfg["use_tls"]:
            server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=10)
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=10)
            try:
                server.starttls()
            except smtplib.SMTPException:
                pass  # STARTTLS optionnel (MailHog ne le supporte pas)

        if cfg["user"] and cfg["password"]:
            server.login(cfg["user"], cfg["password"])

        server.sendmail(cfg["from_addr"], [to_addr], msg.as_string())
        server.quit()
        logger.info("email_sent", to=to_addr, subject=subject)
    except Exception as e:
        logger.error("email_send_failed", error=str(e), to=to_addr)
        raise


async def send_security_alert(
    *,
    decision: str,
    user_id: str,
    user_email: str,
    action: str,
    risk_score: float,
    factors: list[str],
    request_id: str,
    blocked_until: str = "",
) -> None:
    """Envoie l'email de sécurité approprié selon la décision."""
    try:
        if decision == "BLOCKED":
            subject  = f"🔴 URGENT — Compte {user_id} bloqué pour activité suspecte"
            html     = _html_blocked(user_id, action, risk_score, factors, blocked_until, request_id)
        elif decision == "INTERRUPTED":
            subject  = f"🟠 Activité suspecte détectée sur votre compte {user_id}"
            html     = _html_interrupted(user_id, action, risk_score, factors, request_id)
        elif decision == "STEP_UP":
            subject  = f"🟡 Vérification MFA requise — {action} sur votre compte"
            html     = _html_stepup(user_id, action, risk_score, request_id)
        else:
            return  # APPROVED → pas d'email

        # Envoi dans un thread pour ne pas bloquer asyncio
        await asyncio.get_event_loop().run_in_executor(
            None, _send_email_sync, user_email, subject, html
        )
    except Exception as e:
        # L'échec d'envoi d'email ne bloque JAMAIS la décision de sécurité
        logger.warning("email_notification_failed", error=str(e), user_id=user_id)

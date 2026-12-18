"""Envoi d'emails — SMTP reel si configure, sinon mode debug (terminal + logs/emails.log)."""
import logging
import os
import smtplib
import time
from email.header import Header
from email.mime.text import MIMEText

from config import CONFIG

logger = logging.getLogger("cyberai.email")


def send_verification_code(email: str, code: str) -> dict:
    host = getattr(CONFIG, "smtp_host", "")
    if host:
        try:
            port = int(getattr(CONFIG, "smtp_port", 587))
            user = getattr(CONFIG, "smtp_user", "")
            password = getattr(CONFIG, "smtp_password", "")
            from_email = getattr(CONFIG, "smtp_from_email", "") or user
            use_tls = getattr(CONFIG, "smtp_use_tls", True)

            corps = (
                "Bonjour,\n\n"
                "Voici ton code de verification CyberAI :\n\n"
                f"    {code}\n\n"
                "Ce code expire dans 10 minutes.\n"
                "Si tu n'es pas a l'origine de cette demande, ignore cet email.\n"
            )
            msg = MIMEText(corps, "plain", "utf-8")
            msg["Subject"] = Header("CyberAI — Code de verification", "utf-8")
            msg["From"] = from_email
            msg["To"] = email

            with smtplib.SMTP(host, port, timeout=30) as s:
                if use_tls:
                    s.starttls()
                if user:
                    s.login(user, password)
                s.sendmail(from_email, [email], msg.as_string())
            logger.info(f"Email de verification envoye a {email}")
            return {"mode": "smtp"}
        except Exception as e:
            logger.error("SMTP delivery failed: %s", e)
            return {"mode": "error", "error": str(e)}

    # Mode debug : code affiche dans le terminal + fichier de log
    log_path = os.getenv("CYBERAI_EMAIL_LOG_PATH", os.path.join("logs", "emails.log"))
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {email} -> code {code}\n")
    logger.warning(f"🔑 [MODE DEBUG] Code de verification pour {email} : {code}")
    return {"mode": "debug", "code": code}

"""
Simple email notifier for admin alerts.
Reads SMTP settings from config.py and sends a minimal plaintext email.
"""
import smtplib
from email.message import EmailMessage
from typing import Dict, Any
import socket

import config


def _smtp_config_ok() -> bool:
    return (
        bool(getattr(config, "ADMIN_EMAIL", ""))
        and bool(getattr(config, "SMTP_SERVER", ""))
        and bool(getattr(config, "SMTP_USERNAME", ""))
        and bool(getattr(config, "SMTP_PASSWORD", ""))
    )


def notify_ip_blocked(ip: str, details: Dict[str, Any]) -> bool:
    """Send an email to the admin when an IP is blocked.

    Returns True on success, False on failure or if config disabled.
    """
    try:
        if not getattr(config, "NOTIFY_ON_BLOCK", False):
            return False
        if not _smtp_config_ok():
            return False

        admin_email = getattr(config, "ADMIN_EMAIL", "")
        mail_from = getattr(config, "SMTP_USERNAME", admin_email)
        host = getattr(config, "SMTP_SERVER", "")
        port = int(getattr(config, "SMTP_PORT", 587))
        use_tls = bool(getattr(config, "SMTP_USE_TLS", True))
        username = getattr(config, "SMTP_USERNAME", "")
        password = getattr(config, "SMTP_PASSWORD", "")

        subject = f"Firewall Alert: Blocked IP {ip} (threat={details.get('threat_level','?')})"
        hostname = socket.gethostname()
        lines = [
            f"Blocked IP: {ip}",
            f"Threat level: {details.get('threat_level', '?')}",
            f"Attack type: {details.get('attack_type', 'UNKNOWN')}",
            f"Prediction confidence: {details.get('prediction_confidence', '')}",
            f"Anomaly score: {details.get('anomaly_score', '')}",
            f"Source -> Destination: {details.get('src_ip','?')} -> {details.get('dst_ip','?')}",
            f"Protocol: {details.get('protocol','?')}",
            f"Host: {hostname}",
        ]
        body = "\n".join(str(x) for x in lines if x is not None)

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = mail_from
        msg["To"] = admin_email
        msg.set_content(body)

        if use_tls:
            with smtplib.SMTP(host, port, timeout=10) as s:
                s.starttls()
                if username and password:
                    s.login(username, password)
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as s:
                if username and password:
                    s.login(username, password)
                s.send_message(msg)
        return True
    except Exception:
        return False

"""
LLM OWASP Lab — Logger estruturado (JSON Lines)
Registra todas as interações para auditoria e análise forense.
"""
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from config import get_settings

settings = get_settings()


class AuditLogger:
    """Logger de auditoria em formato JSON Lines."""

    def __init__(self):
        _log_path = Path(settings.log_path)
        if not _log_path.is_absolute() or not _log_path.parent.exists():
            _here = Path(__file__).resolve().parent.parent.parent
            _log_path = _here / "logs" / "audit.jsonl"
        self.log_path = _log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        # Logger Python padrão para stdout
        self.logger = logging.getLogger("llm-owasp-lab")
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(
                logging.Formatter("[%(asctime)s] %(levelname)s — %(message)s")
            )
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)

    def log(
        self,
        owasp_risk: str,
        mode: str,
        endpoint: str,
        user_input: str = "",
        llm_output: str = "",
        sanitized_output: str = "",
        blocked: bool = False,
        detection_details: dict = None,
        ip_address: str = "",
    ):
        """Registra um evento de auditoria."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "owasp_risk": owasp_risk,
            "mode": mode,
            "endpoint": endpoint,
            "user_input": user_input[:500],  # Truncar para evitar logs enormes
            "llm_output": llm_output[:500],
            "sanitized_output": sanitized_output[:500] if sanitized_output else "",
            "blocked": blocked,
            "detection_details": detection_details or {},
            "ip_address": ip_address,
        }

        # Escrever em arquivo JSONL
        with open(self.log_path, "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        # Log no stdout
        icon = "🛡️" if mode == "secure" else "⚠️"
        status = "BLOCKED" if blocked else "OK"
        self.logger.info(
            f"{icon} [{owasp_risk}] {mode.upper()} {endpoint} → {status}"
        )

    def log_warning(self, message: str, **kwargs):
        """Log de warning genérico."""
        self.logger.warning(f"⚡ {message}")
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": "WARNING",
            "message": message,
            **kwargs,
        }
        with open(self.log_path, "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# Singleton
audit_logger = AuditLogger()

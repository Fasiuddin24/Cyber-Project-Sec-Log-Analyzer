"""Optional pseudonymization of usernames and IP addresses before processing/storage."""
import hashlib
import os
from dataclasses import replace

from .models import Event


class Redactor:
    """Replaces identifiers with stable pseudonyms. The salt comes from the
    LOG_ANALYZER_SALT environment variable (never hard-coded)."""

    def __init__(self, salt=None):
        self.salt = salt if salt is not None else os.environ.get("LOG_ANALYZER_SALT", "")

    def _token(self, prefix: str, value: str) -> str:
        digest = hashlib.sha256((self.salt + value).encode("utf-8")).hexdigest()[:8]
        return f"{prefix}_{digest}"

    def redact_event(self, e: Event) -> Event:
        user = self._token("user", e.username) if e.username else ""
        ip = self._token("ip", e.source_ip) if e.source_ip else ""
        message = e.message
        if e.username:
            message = message.replace(e.username, user)
        if e.source_ip:
            message = message.replace(e.source_ip, ip)
        return replace(e, username=user, source_ip=ip, message=message)

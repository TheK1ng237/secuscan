"""Modèle Evidence - Preuve collectée avec masquage et empreinte."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from hashlib import sha256
from typing import Any, Optional
import json
import re

from pydantic import BaseModel, Field, field_validator



class EvidenceSource(str, Enum):
    """Source de la preuve."""

    RDAP = "rdap"
    WHOIS = "whois"
    DNS = "dns"
    HTTP = "http"
    TLS = "tls"
    AI = "ai"  # Pour les interprétations IA (marquées comme telles)


@dataclass(frozen=True, slots=True)
class EvidenceValue:
    """Valeur de preuve avec masquage automatique des données sensibles.

    Le masquage est appliqué DÈS LA CRÉATION, avant toute écriture ou envoi à l'IA.
    Utilise EnhancedMasking pour un masquage contextuel avancé.
    """

    raw: str
    masked: str
    is_sensitive: bool = False
    applied_rules: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def create(cls, value: str, source: EvidenceSource) -> EvidenceValue:
        """Crée une EvidenceValue avec masquage avancé selon la source.

        Args:
            value: Valeur brute collectée.
            source: Source de la preuve (détermine les règles de masquage).

        Returns:
            EvidenceValue avec valeur masquée et règles appliquées.
        """
        if not value or not isinstance(value, str):
            return cls(raw="", masked="", is_sensitive=False, applied_rules=())

        masked, is_sensitive = _mask_value(value, source)
        applied_rules: tuple[str, ...] = ()
        if re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
            applied_rules += ("JWT tokens",)
        if re.search(r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]", value):
            applied_rules += ("API keys/secrets génériques",)
        if re.search(r"@[^@\s]+", value):
            applied_rules += ("Emails",)
        if re.search(r"\b(?:10\.|172\.(?:1[6-9]|2\d|3[0-1])\.|192\.168\.|169\.254\.|127\.)", value):
            applied_rules += ("Private IP",)
        if is_sensitive and not applied_rules:
            applied_rules = ("domain_basic_masking",)
        return cls(raw=value, masked=masked, is_sensitive=is_sensitive, applied_rules=applied_rules)

    def to_dict(self, include_raw: bool = False) -> dict:
        """Sérialisation. Par défaut, n'inclut PAS la valeur brute."""
        result = {
            "masked": self.masked,
            "is_sensitive": self.is_sensitive,
            "applied_rules": list(self.applied_rules),
        }
        if include_raw:
            result["raw"] = self.raw
        return result


def _mask_value(value: str, source: EvidenceSource) -> tuple[str, bool]:
    masked = value
    is_sensitive = False
    patterns = [
        (r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "[JWT_MASKED]"),
        (r"Bearer\s+[A-Za-z0-9._-]{20,}", "Bearer [TOKEN_MASKED]"),
        (r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*[A-Za-z0-9._-]+", r"\1: [SECRET_MASKED]"),
        (r"\b([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", r"\1***@\2"),
        (r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", "[PRIVATE_IP]"),
        (r"\b(172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b", "[PRIVATE_IP]"),
        (r"\b(192\.168\.\d{1,3}\.\d{1,3})\b", "[PRIVATE_IP]"),
        (r"\b(169\.254\.\d{1,3}\.\d{1,3})\b", "[LINK_LOCAL_IP]"),
        (r"\b(127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", "[LOOPBACK_IP]"),
    ]
    for pattern, replacement in patterns:
        new_masked = re.sub(pattern, replacement, masked)
        if new_masked != masked:
            is_sensitive = True
            masked = new_masked

    if source == EvidenceSource.HTTP:
        masked, sensitive = _mask_http(masked)
        is_sensitive = is_sensitive or sensitive
    return masked, is_sensitive


def _mask_http(value: str) -> tuple[str, bool]:
    masked = re.sub(
        r"(Set-Cookie:\s*[^=]+=)([^;]+)",
        r"\1[COOKIE_MASKED]",
        value,
        flags=re.IGNORECASE,
    )
    masked = re.sub(
        r"(Cookie:\s*)([^;\n]+)",
        r"\1[COOKIE_MASKED]",
        masked,
        flags=re.IGNORECASE,
    )
    masked = re.sub(
        r"(Authorization:\s*)(Basic|Bearer|Digest)\s+(?!\[)[^\s\n]+",
        r"\1\2 [AUTH_MASKED]",
        masked,
        flags=re.IGNORECASE,
    )
    is_sensitive = "[COOKIE_MASKED]" in masked or "[AUTH_MASKED]" in masked
    return masked, is_sensitive


@dataclass(frozen=True, slots=True)
class Evidence:
    """Preuve collectée lors d'un scan.

    Attributes:
        id: Identifiant stable (hash du contenu + source + timestamp).
        source: Source de la preuve (rdap, dns, http, tls, ai).
        collector: Nom du collecteur (ex: "rdap", "dns_a", "http_headers").
        observed_at: Horodatage UTC de l'observation.
        value: Valeur masquée (EvidenceValue).
        fingerprint: Empreinte SHA-256 de la valeur brute (pour déduplication).
        metadata: Métadonnées additionnelles (ex: record_type pour DNS).
    """

    id: str
    source: EvidenceSource
    collector: str
    observed_at: datetime
    value: EvidenceValue
    fingerprint: str
    metadata: dict = field(default_factory=dict)

    @property
    def raw_value(self) -> str:
        return self.value.raw

    @property
    def masked_value(self) -> str:
        return self.value.masked

    @classmethod
    def create(
        cls,
        source: EvidenceSource,
        collector: str,
        raw_value: str,
        metadata: Optional[dict] = None,
        observed_at: Optional[datetime] = None,
    ) -> Evidence:
        """Crée une Evidence avec ID stable et empreinte.

        Args:
            source: Source de la preuve.
            collector: Nom du module collecteur.
            raw_value: Valeur brute collectée.
            metadata: Métadonnées optionnelles.
            observed_at: Horodatage (défaut: maintenant UTC).

        Returns:
            Evidence prête à l'emploi.
        """
        if observed_at is None:
            observed_at = datetime.now(timezone.utc)

        evidence_value = EvidenceValue.create(raw_value, source)

        # Empreinte de la valeur brute (pour déduplication)
        fingerprint = sha256(raw_value.encode("utf-8")).hexdigest()[:16]

        # ID stable : source + collector + fingerprint + timestamp court
        ts_short = observed_at.strftime("%Y%m%d%H%M%S")
        evidence_id = f"{source.value}_{collector}_{fingerprint}_{ts_short}"

        return cls(
            id=evidence_id,
            source=source,
            collector=collector,
            observed_at=observed_at,
            value=evidence_value,
            fingerprint=fingerprint,
            metadata=metadata or {},
        )

    def to_dict(self, include_raw: bool = False) -> dict:
        """Sérialisation pour JSON."""
        return {
            "id": self.id,
            "source": self.source.value,
            "collector": self.collector,
            "observed_at": self.observed_at.isoformat(),
            "value": self.value.to_dict(include_raw=include_raw),
            "fingerprint": self.fingerprint,
            "metadata": self.metadata,
        }
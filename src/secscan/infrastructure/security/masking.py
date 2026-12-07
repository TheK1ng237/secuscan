"""Masquage avancé des données sensibles - Renforcé pour la Phase 2."""

from __future__ import annotations

import re
from typing import Optional
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class MaskingRule:
    """Règle de masquage."""
    pattern: str
    replacement: str
    description: str
    flags: int = 0


class EnhancedMasking:
    """Masquage avancé avec règles configurables par source.

    Améliorations Phase 2 :
    - Règles extensibles par source
    - Masquage contextuel (JSON, headers, body)
    - Détection de patterns sensibles supplémentaires
    - Audit trail des masquages
    """

    # Règles communes (toutes sources)
    COMMON_RULES = [
        MaskingRule(
            pattern=r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
            replacement="[JWT_MASKED]",
            description="JWT tokens",
        ),
        MaskingRule(
            pattern=r"Bearer\s+[A-Za-z0-9._\-]{20,}",
            replacement="Bearer [TOKEN_MASKED]",
            description="Bearer tokens",
        ),
        MaskingRule(
            pattern=r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*[A-Za-z0-9._\-]{20,}",
            replacement=r"\1: [SECRET_MASKED]",
            description="API keys/secrets génériques",
        ),
        MaskingRule(
            pattern=r"\b([A-Za-z0-9])[A-Za-z0-9._%+\-]*@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b",
            replacement=r"\1***@\2",
            description="Emails",
        ),
        MaskingRule(
            pattern=r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b",
            replacement="[PRIVATE_IP]",
            description="IPv4 privée 10.x",
        ),
        MaskingRule(
            pattern=r"\b(172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b",
            replacement="[PRIVATE_IP]",
            description="IPv4 privée 172.16-31",
        ),
        MaskingRule(
            pattern=r"\b(192\.168\.\d{1,3}\.\d{1,3})\b",
            replacement="[PRIVATE_IP]",
            description="IPv4 privée 192.168",
        ),
        MaskingRule(
            pattern=r"\b(169\.254\.\d{1,3}\.\d{1,3})\b",
            replacement="[LINK_LOCAL_IP]",
            description="IPv4 link-local",
        ),
        MaskingRule(
            pattern=r"\b(127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b",
            replacement="[LOOPBACK_IP]",
            description="IPv4 loopback",
        ),
        # IPv6 privées
        MaskingRule(
            pattern=r"\b(fe80:[0-9a-fA-F:]+)\b",
            replacement="[LINK_LOCAL_IPV6]",
            description="IPv6 link-local",
        ),
        MaskingRule(
            pattern=r"\b(f[c-d][0-9a-fA-F]{2}:[0-9a-fA-F:]+)\b",
            replacement="[ULA_IPV6]",
            description="IPv6 ULA (fc00::/7)",
        ),
        # Clés privées PEM
        MaskingRule(
            pattern=r"-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----[\s\S]*?-----END(?: [A-Z]+)? PRIVATE KEY-----",
            replacement="[PRIVATE_KEY_MASKED]",
            description="Clés privées PEM",
            flags=re.IGNORECASE | re.DOTALL,
        ),
        # Certificats (optionnel - peut être utile de les garder)
        # MaskingRule(
        #     pattern=r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----",
        #     replacement="[CERTIFICATE_MASKED]",
        #     description="Certificats PEM",
        #     flags=re.IGNORECASE | re.DOTALL,
        # ),
    ]

    # Règles spécifiques HTTP
    HTTP_RULES = [
        MaskingRule(
            pattern=r"(Set-Cookie:\s*[^=]+=)([^;\n]+)",
            replacement=r"\1[COOKIE_MASKED]",
            description="Cookies Set-Cookie",
            flags=re.IGNORECASE,
        ),
        MaskingRule(
            pattern=r"(Cookie:\s*)([^;\n]+)",
            replacement=r"\1[COOKIE_MASKED]",
            description="Cookies Header",
            flags=re.IGNORECASE,
        ),
        MaskingRule(
            pattern=r"(Authorization:\s*)(Basic|Bearer|Digest|Negotiate)\s+(?!\[)[^\s\n]+",
            replacement=r"\1\2 [AUTH_MASKED]",
            description="Authorization headers",
            flags=re.IGNORECASE,
        ),
        MaskingRule(
            pattern=r"(Proxy-Authorization:\s*)[^\s\n]+",
            replacement=r"\1[AUTH_MASKED]",
            description="Proxy-Authorization",
            flags=re.IGNORECASE,
        ),
        MaskingRule(
            pattern=r"(X-API-Key:\s*)[^\s\n]+",
            replacement=r"\1[API_KEY_MASKED]",
            description="X-API-Key headers",
            flags=re.IGNORECASE,
        ),
        MaskingRule(
            pattern=r"(X-Auth-Token:\s*)[^\s\n]+",
            replacement=r"\1[AUTH_TOKEN_MASKED]",
            description="X-Auth-Token headers",
            flags=re.IGNORECASE,
        ),
    ]

    # Règles spécifiques DNS
    DNS_RULES = [
        MaskingRule(
            pattern=r'"([A-Za-z0-9._\-]{32,})"',
            replacement='"[TXT_SECRET_MASKED]"',
            description="Enregistrements TXT longs (secrets potentiels)",
        ),
        MaskingRule(
            pattern=r"(?i)(acme-challenge|_acme-challenge)\s+\d+\s+IN\s+TXT\s+\"[^\"]+\"",
            replacement=r"\1 [ACME_TXT_MASKED]",
            description="ACME challenge TXT",
        ),
    ]

    # Règles spécifiques TLS
    TLS_RULES = [
        MaskingRule(
            pattern=r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----",
            replacement="[PRIVATE_KEY_MASKED]",
            description="Clés privées dans preuves TLS",
            flags=re.IGNORECASE | re.DOTALL,
        ),
    ]

    # Règles spécifiques RDAP/WHOIS
    RDAP_RULES = [
        MaskingRule(
            pattern=r"(?i)(phone|fax|email|address|street|city|postal|zip)\s*[:=]\s*[^\n]+",
            replacement=r"\1: [PII_MASKED]",
            description="Données personnelles RDAP",
        ),
        MaskingRule(
            pattern=r"\b\d{10,}\b",  # Numéros de téléphone longs, etc.
            replacement="[PHONE_MASKED]",
            description="Numéros de téléphone potentiels",
        ),
    ]

    def __init__(self, custom_rules: Optional[dict[str, list[MaskingRule]]] = None) -> None:
        """Initialise avec règles par défaut + règles personnalisées.

        Args:
            custom_rules: Dict source -> liste de MaskingRule additionnelles
        """
        self._rules_by_source = {
            "common": self.COMMON_RULES,
            "http": self.HTTP_RULES,
            "dns": self.DNS_RULES,
            "tls": self.TLS_RULES,
            "rdap": self.RDAP_RULES,
        }

        if custom_rules:
            for source, rules in custom_rules.items():
                if source in self._rules_by_source:
                    self._rules_by_source[source].extend(rules)
                else:
                    self._rules_by_source[source] = rules

    def mask(self, value: str, source: str) -> tuple[str, bool, list[str]]:
        """Applique le masquage pour une source donnée.

        Args:
            value: Valeur brute à masquer.
            source: Source de la preuve (http, dns, tls, rdap, etc.)

        Returns:
            Tuple (valeur_masquée, est_sensible, liste_descriptions_règles_appliquées)
        """
        if not value or not isinstance(value, str):
            return "", False, []

        masked = value
        is_sensitive = False
        applied_rules = []

        # Règles communes
        for rule in self._rules_by_source.get("common", []):
            new_masked, count = self._apply_rule(masked, rule)
            if count > 0:
                masked = new_masked
                is_sensitive = True
                applied_rules.append(rule.description)

        # Règles spécifiques à la source
        for rule in self._rules_by_source.get(source.lower(), []):
            new_masked, count = self._apply_rule(masked, rule)
            if count > 0:
                masked = new_masked
                is_sensitive = True
                applied_rules.append(rule.description)

        return masked, is_sensitive, applied_rules

    def _apply_rule(self, value: str, rule: MaskingRule) -> tuple[str, int]:
        """Applique une règle de masquage."""
        new_value, count = re.subn(rule.pattern, rule.replacement, value, flags=rule.flags)
        return new_value, count

    def mask_json(self, json_str: str, source: str) -> tuple[str, bool, list[str]]:
        """Masque les valeurs sensibles dans une chaîne JSON.

        Parse le JSON, masque les valeurs de champs sensibles, resérialise.
        """
        import json

        try:
            data = json.loads(json_str)
            masked_data, is_sensitive, applied = self._mask_dict_values(data, source)
            return json.dumps(masked_data, ensure_ascii=False, sort_keys=True), is_sensitive, applied
        except json.JSONDecodeError:
            # Pas du JSON valide, masquer comme texte brut
            return self.mask(json_str, source)

    def _mask_dict_values(self, obj: dict, source: str, path: str = "") -> tuple[dict, bool, list[str]]:
        """Masque récursivement les valeurs dans un dictionnaire."""
        SENSITIVE_KEYS = {
            "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
            "authorization", "cookie", "set-cookie", "private_key", "privatekey",
            "access_token", "refresh_token", "client_secret", "client_id",
            "ssh_key", "ssh_private_key", "aws_secret", "aws_access_key",
        }

        masked_obj = {}
        is_sensitive = False
        applied_rules = []

        for key, value in obj.items():
            current_path = f"{path}.{key}" if path else key
            key_lower = key.lower()

            if isinstance(value, str):
                # Vérifier si la clé est sensible
                if any(sk in key_lower for sk in SENSITIVE_KEYS):
                    masked_obj[key] = "[MASKED]"
                    is_sensitive = True
                    applied_rules.append(f"Champ sensible: {current_path}")
                else:
                    # Appliquer masquage contextuel
                    masked_val, sensitive, rules = self.mask(value, source)
                    masked_obj[key] = masked_val
                    if sensitive:
                        is_sensitive = True
                        applied_rules.extend([f"{current_path}: {r}" for r in rules])

            elif isinstance(value, dict):
                masked_sub, sensitive, rules = self._mask_dict_values(value, source, current_path)
                masked_obj[key] = masked_sub
                if sensitive:
                    is_sensitive = True
                    applied_rules.extend(rules)

            elif isinstance(value, list):
                masked_list = []
                for i, item in enumerate(value):
                    if isinstance(item, dict):
                        masked_item, sensitive, rules = self._mask_dict_values(item, source, f"{current_path}[{i}]")
                        masked_list.append(masked_item)
                        if sensitive:
                            is_sensitive = True
                            applied_rules.extend(rules)
                    elif isinstance(item, str):
                        masked_item, sensitive, rules = self.mask(item, source)
                        masked_list.append(masked_item)
                        if sensitive:
                            is_sensitive = True
                            applied_rules.extend([f"{current_path}[{i}]: {r}" for r in rules])
                    else:
                        masked_list.append(item)
                masked_obj[key] = masked_list

            else:
                masked_obj[key] = value

        return masked_obj, is_sensitive, applied_rules


# Instance globale par défaut
DEFAULT_MASKING = EnhancedMasking()
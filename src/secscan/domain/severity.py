"""Modèle de sévérité et règles - Phase 4: Moteur de règles."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
import re
from datetime import datetime, timedelta, timezone


class Severity(str, Enum):
    """Niveaux de sévérité ordonnés."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def score(self) -> int:
        """Score numérique pour tri/agrégation."""
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 5,
            Severity.HIGH: 10,
            Severity.CRITICAL: 20,
        }[self]

    @property
    def label(self) -> str:
        """Label humain."""
        return {
            Severity.INFO: "Informationnel",
            Severity.LOW: "Faible",
            Severity.MEDIUM: "Moyen",
            Severity.HIGH: "Élevé",
            Severity.CRITICAL: "Critique",
        }[self]

    @property
    def color(self) -> str:
        """Couleur pour rapport (hex)."""
        return {
            Severity.INFO: "#3b82f6",
            Severity.LOW: "#22c55e",
            Severity.MEDIUM: "#f59e0b",
            Severity.HIGH: "#ef4444",
            Severity.CRITICAL: "#7f1d1d",
        }[self]

    @property
    def weight(self) -> int:
        return self.score

    @property
    def label_fr(self) -> str:
        return self.label

    def __lt__(self, other: Severity) -> bool:
        return self.score < other.score

    def __le__(self, other: Severity) -> bool:
        return self.score <= other.score

    def __gt__(self, other: Severity) -> bool:
        return self.score > other.score

    def __ge__(self, other: Severity) -> bool:
        return self.score >= other.score


@dataclass(frozen=True, slots=True)
class Rule:
    """Règle de détection de finding.

    Une règle examine des preuves (Evidence) et produit un Finding si la condition est remplie.
    """

    id: str
    name: str
    description: str
    severity: Severity
    source: str  # Source d'évidence requise (dns, tls, http, rdap)
    collectors: tuple[str, ...]  # Collecteurs concernés (ex: ("dns_a", "dns_aaaa"))
    condition: str  # Expression Python évaluable (accès aux métadonnées + raw_value parsé)
    remediation: Optional[str] = None
    references: tuple[str, ...] = field(default_factory=tuple)
    tags: tuple[str, ...] = field(default_factory=tuple)

    def matches(self, evidence_metadata: dict, raw_value_parsed: dict) -> bool:
        """Évalue la condition sur une preuve."""
        try:
            # Contexte d'évaluation sécurisé
            context = {
                "meta": evidence_metadata,
                "data": raw_value_parsed,
                "re": re,
                "datetime": datetime,
                "timedelta": timedelta,
                "timezone": timezone,
                "len": len,
                "any": any,
                "all": all,
                "min": min,
                "max": max,
                "sum": sum,
                "isinstance": isinstance,
            }
            return bool(eval(self.condition, {"__builtins__": {}}, context))
        except Exception:
            return False


# Règles prédéfinies (Phase 4 - MVP)
DEFAULT_RULES: tuple[Rule, ...] = (
    # === TLS Rules ===
    Rule(
        id="tls-cert-expired",
        name="Certificat TLS expiré",
        description="Le certificat TLS est expiré",
        severity=Severity.CRITICAL,
        source="tls",
        collectors=("tls_validity",),
        condition='data.get("is_expired") is True',
        remediation="Renouveler le certificat TLS immédiatement",
        references=("https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",),
        tags=("tls", "certificate", "expiry"),
    ),
    Rule(
        id="tls-cert-expiring-soon",
        name="Certificat TLS expire bientôt",
        description="Le certificat TLS expire dans moins de 30 jours",
        severity=Severity.HIGH,
        source="tls",
        collectors=("tls_validity",),
        condition='0 < data.get("days_until_expiry", 999) <= 30',
        remediation="Planifier le renouvellement du certificat TLS",
        references=("https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",),
        tags=("tls", "certificate", "expiry"),
    ),
    Rule(
        id="tls-cert-expiring-warning",
        name="Certificat TLS expire dans 60 jours",
        description="Le certificat TLS expire dans 31-60 jours",
        severity=Severity.MEDIUM,
        source="tls",
        collectors=("tls_validity",),
        condition='30 < data.get("days_until_expiry", 999) <= 60',
        remediation="Surveiller l'expiration et planifier le renouvellement",
        tags=("tls", "certificate", "expiry"),
    ),
    Rule(
        id="tls-self-signed",
        name="Certificat auto-signé",
        description="Le certificat TLS est auto-signé (non validé par une CA de confiance)",
        severity=Severity.HIGH,
        source="tls",
        collectors=("tls_self_signed",),
        condition='data.get("is_self_signed") is True',
        remediation="Remplacer par un certificat émis par une CA de confiance",
        references=("https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",),
        tags=("tls", "certificate", "self-signed"),
    ),
    Rule(
        id="tls-hostname-mismatch",
        name="Inadéquation nom d'hôte certificat",
        description="Le nom d'hôte ne correspond pas aux SAN/CN du certificat",
        severity=Severity.HIGH,
        source="tls",
        collectors=("tls_hostname_match",),
        condition='data.get("matches") is False',
        remediation="Utiliser un certificat valide pour ce nom d'hôte (SAN ou wildcard)",
        references=("https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",),
        tags=("tls", "certificate", "hostname"),
    ),
    Rule(
        id="tls-weak-signature-algorithm",
        name="Algorithme de signature faible",
        description="Certificat utilisant SHA-1 ou MD5 (algorithmes dépréciés)",
        severity=Severity.HIGH,
        source="tls",
        collectors=("tls_signature_algorithm",),
        condition='data.get("algorithm", "").lower() in ("sha1", "md5", "sha224")',
        remediation="Regénérer le certificat avec SHA-256 ou supérieur",
        references=("https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",),
        tags=("tls", "certificate", "crypto"),
    ),
    Rule(
        id="tls-weak-key-size",
        name="Taille de clé RSA insuffisante",
        description="Clé publique RSA < 2048 bits",
        severity=Severity.MEDIUM,
        source="tls",
        collectors=("tls_public_key",),
        condition='data.get("public_key", {}).get("type") == "RSAPrivateKey" and data.get("public_key", {}).get("size", 0) < 2048',
        remediation="Utiliser une clé RSA >= 2048 bits ou ECC (P-256+)",
        references=("https://owasp.org/www-project-top-ten/2021/A02_2021-Cryptographic_Failures",),
        tags=("tls", "certificate", "crypto"),
    ),
    Rule(
        id="tls-version-1-0",
        name="TLS 1.0 supporté",
        description="Le serveur supporte TLS 1.0 (déprécié, non sécurisé)",
        severity=Severity.MEDIUM,
        source="tls",
        collectors=("tls_versions",),
        condition='data.get("versions", {}).get("TLSv1") is True',
        remediation="Désactiver TLS 1.0 et 1.1, n'autoriser que TLS 1.2+",
        references=("https://www.rfc-editor.org/rfc/rfc8996",),
        tags=("tls", "protocol", "deprecated"),
    ),
    Rule(
        id="tls-version-1-1",
        name="TLS 1.1 supporté",
        description="Le serveur supporte TLS 1.1 (déprécié)",
        severity=Severity.LOW,
        source="tls",
        collectors=("tls_versions",),
        condition='data.get("versions", {}).get("TLSv1.1") is True',
        remediation="Désactiver TLS 1.1, n'autoriser que TLS 1.2+",
        references=("https://www.rfc-editor.org/rfc/rfc8996",),
        tags=("tls", "protocol", "deprecated"),
    ),
    Rule(
        id="tls-version-1-3-missing",
        name="TLS 1.3 non supporté",
        description="Le serveur ne supporte pas TLS 1.3 (recommandé)",
        severity=Severity.INFO,
        source="tls",
        collectors=("tls_versions",),
        condition='data.get("versions", {}).get("TLSv1.3") is not True',
        remediation="Activer TLS 1.3 pour meilleure sécurité et performance",
        references=("https://www.rfc-editor.org/rfc/rfc8446",),
        tags=("tls", "protocol", "best-practice"),
    ),

    # === DNS Rules ===
    Rule(
        id="dns-no-spf",
        name="Aucun enregistrement SPF",
        description="Le domaine n'a pas d'enregistrement SPF (protection anti-spoofing email)",
        severity=Severity.MEDIUM,
        source="dns",
        collectors=("dns_spf",),
        condition='len(data.get("spf_records", [])) == 0',
        remediation="Ajouter un enregistrement SPF (ex: v=spf1 include:_spf.example.com ~all)",
        references=("https://datatracker.ietf.org/doc/html/rfc7208",),
        tags=("dns", "email", "spf", "spoofing"),
    ),
    Rule(
        id="dns-spf-all",
        name="SPF permissif (~all ou +all)",
        description="SPF utilise ~all (softfail) ou +all (pass all) au lieu de -all",
        severity=Severity.LOW,
        source="dns",
        collectors=("dns_spf",),
        condition='any("~all" in r or "+all" in r for r in data.get("spf_records", []))',
        remediation="Utiliser -all (hard fail) dans l'enregistrement SPF",
        references=("https://datatracker.ietf.org/doc/html/rfc7208",),
        tags=("dns", "email", "spf"),
    ),
    Rule(
        id="dns-no-dmarc",
        name="Aucun enregistrement DMARC",
        description="Le domaine n'a pas d'enregistrement DMARC (politique de gestion SPF/DKIM)",
        severity=Severity.MEDIUM,
        source="dns",
        collectors=("dns_dmarc",),
        condition='len(data.get("dmarc_records", [])) == 0',
        remediation="Ajouter un enregistrement DMARC (ex: v=DMARC1; p=reject; rua=mailto:dmarc@example.com)",
        references=("https://datatracker.ietf.org/doc/html/rfc7489",),
        tags=("dns", "email", "dmarc", "spoofing"),
    ),
    Rule(
        id="dns-dmarc-none",
        name="DMARC politique none",
        description="DMARC a une politique p=none (monitoring seulement, pas de protection)",
        severity=Severity.LOW,
        source="dns",
        collectors=("dns_dmarc",),
        condition='any("p=none" in r for r in data.get("dmarc_records", []))',
        remediation="Passer à p=quarantine ou p=reject après validation",
        references=("https://datatracker.ietf.org/doc/html/rfc7489",),
        tags=("dns", "email", "dmarc"),
    ),
    Rule(
        id="dns-no-dnssec",
        name="DNSSEC non activé",
        description="Aucun enregistrement DS trouvé (DNSSEC non déployé)",
        severity=Severity.LOW,
        source="dns",
        collectors=("dns_dnssec",),
        condition='data.get("has_ds") is False',
        remediation="Activer DNSSEC chez le registrar et configurer les enregistrements DS",
        references=("https://datatracker.ietf.org/doc/html/rfc4033",),
        tags=("dns", "dnssec", "integrity"),
    ),
    Rule(
        id="dns-caa-missing",
        name="Aucun enregistrement CAA",
        description="Le domaine n'a pas d'enregistrement CAA (restriction autorités de certification)",
        severity=Severity.INFO,
        source="dns",
        collectors=("dns_caa",),
        condition='len(data.get("records", [])) == 0',
        remediation="Ajouter un enregistrement CAA (ex: 0 issue \"letsencrypt.org\")",
        references=("https://datatracker.ietf.org/doc/html/rfc8659",),
        tags=("dns", "caa", "pki"),
    ),

    # === HTTP Security Headers Rules ===
    Rule(
        id="http-hsts-missing",
        name="HSTS absent",
        description="En-tête Strict-Transport-Security manquant (HTTPS non forcé)",
        severity=Severity.MEDIUM,
        source="http",
        collectors=("http_header_hsts",),
        condition='not data.get("value", "").strip()',
        remediation="Ajouter HSTS: max-age=31536000; includeSubDomains; preload",
        references=("https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",),
        tags=("http", "headers", "hsts", "https"),
    ),
    Rule(
        id="http-hsts-short",
        name="HSTS max-age trop court",
        description="HSTS max-age < 6 mois (15768000 secondes)",
        severity=Severity.LOW,
        source="http",
        collectors=("http_header_hsts",),
        condition=r'data.get("value", "") and "max-age=" in data.get("value", "") and int(re.search(r"max-age=(\d+)", data.get("value", "")).group(1)) < 15768000',
        remediation="Augmenter max-age à au moins 31536000 (1 an)",
        references=("https://tools.ietf.org/html/rfc6797",),
        tags=("http", "headers", "hsts"),
    ),
    Rule(
        id="http-csp-missing",
        name="CSP absent",
        description="Content-Security-Policy manquant (protection XSS/injection)",
        severity=Severity.MEDIUM,
        source="http",
        collectors=("http_header_csp",),
        condition='not data.get("value", "").strip()',
        remediation="Implémenter une politique CSP restrictive (default-src 'self', script-src, style-src, etc.)",
        references=("https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",),
        tags=("http", "headers", "csp", "xss"),
    ),
    Rule(
        id="http-csp-unsafe-inline",
        name="CSP unsafe-inline",
        description="CSP autorise 'unsafe-inline' pour scripts/styles (réduit la protection XSS)",
        severity=Severity.LOW,
        source="http",
        collectors=("http_header_csp",),
        condition='"unsafe-inline" in data.get("value", "")',
        remediation="Remplacer unsafe-inline par nonces ou hashes, ou déplacer scripts/styles en fichiers externes",
        references=("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src",),
        tags=("http", "headers", "csp", "xss"),
    ),
    Rule(
        id="http-xfo-missing",
        name="X-Frame-Options absent",
        description="Protection contre clickjacking manquante",
        severity=Severity.LOW,
        source="http",
        collectors=("http_header_x_frame_options",),
        condition='not data.get("value", "").strip()',
        remediation="Ajouter X-Frame-Options: DENY ou SAMEORIGIN",
        references=("https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",),
        tags=("http", "headers", "clickjacking"),
    ),
    Rule(
        id="http-xcto-missing",
        name="X-Content-Type-Options absent",
        description="Protection MIME sniffing manquante",
        severity=Severity.INFO,
        source="http",
        collectors=("http_header_x_content_type_options",),
        condition='not data.get("value", "").strip()',
        remediation="Ajouter X-Content-Type-Options: nosniff",
        references=("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",),
        tags=("http", "headers", "mime-sniffing"),
    ),
    Rule(
        id="http-referrer-policy-missing",
        name="Referrer-Policy absent",
        description="Politique de référent non définie (fuite d'information possible)",
        severity=Severity.INFO,
        source="http",
        collectors=("http_header_referrer_policy",),
        condition='not data.get("value", "").strip()',
        remediation="Ajouter Referrer-Policy: strict-origin-when-cross-origin",
        references=("https://w3c.github.io/webappsec-referrer-policy/",),
        tags=("http", "headers", "privacy"),
    ),
    Rule(
        id="http-permissions-policy-missing",
        name="Permissions-Policy absent",
        description="Politique de permissions (Feature Policy) non définie",
        severity=Severity.INFO,
        source="http",
        collectors=("http_header_permissions_policy",),
        condition='not data.get("value", "").strip()',
        remediation="Définir Permissions-Policy pour restreindre les APIs navigateur (geolocation, microphone, etc.)",
        references=("https://w3c.github.io/webappsec-permissions-policy/",),
        tags=("http", "headers", "permissions"),
    ),
    Rule(
        id="http-cookie-insecure",
        name="Cookie sans attribut Secure",
        description="Cookie de session sans flag Secure (transmis en clair sur HTTP)",
        severity=Severity.MEDIUM,
        source="http",
        collectors=("http_cookies",),
        condition='any(not c.get("secure") for c in data.get("cookies", []))',
        remediation="Ajouter l'attribut Secure à tous les cookies de session/authentification",
        references=("https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",),
        tags=("http", "cookies", "secure"),
    ),
    Rule(
        id="http-cookie-no-httponly",
        name="Cookie sans HttpOnly",
        description="Cookie accessible via JavaScript (risque XSS vol de session)",
        severity=Severity.MEDIUM,
        source="http",
        collectors=("http_cookies",),
        condition='any(not c.get("httponly") for c in data.get("cookies", []))',
        remediation="Ajouter l'attribut HttpOnly aux cookies de session/authentification",
        references=("https://owasp.org/www-project-top-ten/2021/A03_2021-Injection",),
        tags=("http", "cookies", "httponly", "xss"),
    ),
    Rule(
        id="http-cookie-lax-samesite",
        name="Cookie SameSite=Lax ou absent",
        description="Cookie sans protection SameSite stricte (risque CSRF)",
        severity=Severity.LOW,
        source="http",
        collectors=("http_cookies",),
        condition='any(c.get("samesite", "").lower() not in ("strict", "lax") for c in data.get("cookies", []))',
        remediation="Définir SameSite=Strict (ou Lax si nécessaire pour compatibilité)",
        references=("https://web.dev/samesite-cookies-explained/",),
        tags=("http", "cookies", "samesite", "csrf"),
    ),

    # === HTTP Technology Disclosure ===
    Rule(
        id="http-server-header",
        name="Divulgation version serveur",
        description="Header Server divulgue la version exacte (ex: nginx/1.20.0)",
        severity=Severity.INFO,
        source="http",
        collectors=("http_technology",),
        condition=r'any(t.get("type") == "server" and re.search(r"\d+\.\d+", t.get("name", "")) for t in data.get("technologies", []))',
        remediation="Masquer la version du serveur (ServerTokens Off pour nginx, ServerSignature Off pour Apache)",
        references=("https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",),
        tags=("http", "disclosure", "server"),
    ),
    Rule(
        id="http-powered-by",
        name="X-Powered-By divulgue framework",
        description="Header X-Powered-By révèle le framework/language (ex: PHP/8.1)",
        severity=Severity.INFO,
        source="http",
        collectors=("http_technology",),
        condition='any(t.get("type") == "framework" for t in data.get("technologies", []))',
        remediation="Supprimer ou masquer X-Powered-By (expose_hide = Off pour PHP)",
        references=("https://owasp.org/www-project-top-ten/2021/A05_2021-Security_Misconfiguration",),
        tags=("http", "disclosure", "framework"),
    ),

    # === RDAP Rules ===
    Rule(
        id="rdap-domain-expiring-soon",
        name="Domaine expire bientôt (< 30 jours)",
        description="Le domaine arrive à expiration dans moins de 30 jours",
        severity=Severity.HIGH,
        source="rdap",
        collectors=("rdap_expiration",),
        condition=(
            'data.get("expiration_date") and '
            '(datetime.fromisoformat(data["expiration_date"].replace("Z", "+00:00")) - datetime.now(timezone.utc)).days <= 30'
        ),
        remediation="Renouveler le domaine immédiatement",
        tags=("rdap", "domain", "expiry"),
    ),
    Rule(
        id="rdap-domain-expiring-warning",
        name="Domaine expire dans 60 jours",
        description="Le domaine arrive à expiration dans 31-60 jours",
        severity=Severity.MEDIUM,
        source="rdap",
        collectors=("rdap_expiration",),
        condition=(
            'data.get("expiration_date") and '
            '30 < (datetime.fromisoformat(data["expiration_date"].replace("Z", "+00:00")) - datetime.now(timezone.utc)).days <= 60'
        ),
        remediation="Planifier le renouvellement du domaine",
        tags=("rdap", "domain", "expiry"),
    ),
    Rule(
        id="rdap-privacy-protection",
        name="Protection vie privée activée",
        description="Le domaine utilise un service de protection de vie privée (masque le propriétaire réel)",
        severity=Severity.INFO,
        source="rdap",
        collectors=("rdap_privacy",),
        condition='data.get("has_privacy_protection") is True',
        remediation="Vérifier que la protection vie privée est intentionnelle pour ce domaine",
        tags=("rdap", "privacy", "whois"),
    ),
    Rule(
        id="rdap-status-client-hold",
        name="Statut clientHold",
        description="Le domaine a un statut clientHold (suspendu par le registrar)",
        severity=Severity.HIGH,
        source="rdap",
        collectors=("rdap_status",),
        condition='any("clienthold" in s.lower() for s in data.get("statuses", []))',
        remediation="Contacter le registrar pour résoudre la suspension",
        references=("https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en",),
        tags=("rdap", "domain", "status"),
    ),
    Rule(
        id="rdap-status-server-hold",
        name="Statut serverHold",
        description="Le domaine a un statut serverHold (suspendu par le registre)",
        severity=Severity.CRITICAL,
        source="rdap",
        collectors=("rdap_status",),
        condition='any("serverhold" in s.lower() for s in data.get("statuses", []))',
        remediation="URGENT: Contacter le registrar/registre immédiatement - domaine suspendu au niveau registre",
        references=("https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en",),
        tags=("rdap", "domain", "status", "urgent"),
    ),
    Rule(
        id="rdap-status-pending-delete",
        name="Statut pendingDelete",
        description="Le domaine est en pendingDelete (suppression imminente)",
        severity=Severity.CRITICAL,
        source="rdap",
        collectors=("rdap_status",),
        condition='any("pendingdelete" in s.lower() for s in data.get("statuses", []))',
        remediation="URGENT: Renouveler immédiatement ou domaine sera supprimé",
        references=("https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en",),
        tags=("rdap", "domain", "status", "urgent"),
    ),
)


def get_rules_by_source(source: str) -> list[Rule]:
    """Filtre les règles par source d'évidence."""
    return [r for r in DEFAULT_RULES if r.source == source]


def get_rules_by_severity(min_severity: Severity = Severity.INFO) -> list[Rule]:
    """Filtre les règles par sévérité minimale."""
    return [r for r in DEFAULT_RULES if r.severity >= min_severity]


def get_all_rule_ids() -> list[str]:
    """Liste tous les IDs de règles."""
    return [r.id for r in DEFAULT_RULES]
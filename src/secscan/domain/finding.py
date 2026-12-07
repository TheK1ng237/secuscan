"""Modèle Finding - Résultat d'évaluation de règle (Phase 4: Moteur de règles).

Ce module remplace l'ancien système de règles SEVERITY_RULES par un modèle
plus flexible basé sur la classe Rule (dans severity.py) et l'évaluation dynamique.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from secscan.domain.evidence import Evidence
from secscan.domain.severity import Rule, Severity


@dataclass(frozen=True, slots=True, init=False)
class Finding:
    """Finding de sécurité issu de l'évaluation d'une règle sur une preuve.

    Représente une vulnérabilité, un problème de configuration ou une observation
    détectée lors du scan.

    La sévérité est DÉTERMINISTE (basée sur la règle), jamais décidée par l'IA.
    """

    id: str
    rule_id: str
    rule_name: str
    description: str
    severity: Severity
    source: str
    collector: str
    evidence_ids: tuple[str, ...]  # IDs des preuves qui ont déclenché le finding
    observed_at: datetime
    remediation: Optional[str] = None
    references: tuple[str, ...] = field(default_factory=tuple)
    tags: tuple[str, ...] = field(default_factory=tuple)
    metadata: dict = field(default_factory=dict)  # Contexte additionnel (ex: jours restants)

    def __init__(self, *args, **kwargs) -> None:
        if args:
            positional_names = (
                "id", "title", "severity", "confidence", "status",
                "asset", "evidence_ids", "impact", "recommendation",
            )
            legacy = dict(zip(positional_names, args))
            legacy.update(kwargs)
        else:
            legacy = kwargs

        if "title" in legacy:
            title = legacy["title"]
            evidence_ids = tuple(legacy.get("evidence_ids", ()) or ())
            status = legacy["status"]
            asset = legacy["asset"]
            impact = legacy.get("impact", "")
            recommendation = legacy.get("recommendation", "")
            references = tuple(legacy.get("references", ()) or ())
            if evidence_ids or status == FindingStatus.FALSE_POSITIVE:
                pass
            else:
                raise ValueError("Un constat (sauf false_positive) doit avoir au moins un evidence_id")
            for evidence_id in evidence_ids:
                if not evidence_id or not evidence_id.strip():
                    raise ValueError("evidence_ids ne peut pas contenir de chaînes vides")

            object.__setattr__(self, "id", legacy["id"])
            object.__setattr__(self, "rule_id", legacy["id"])
            object.__setattr__(self, "rule_name", title)
            object.__setattr__(self, "description", impact)
            object.__setattr__(self, "severity", legacy["severity"])
            object.__setattr__(self, "source", "legacy")
            object.__setattr__(self, "collector", "legacy")
            object.__setattr__(self, "evidence_ids", evidence_ids)
            object.__setattr__(self, "observed_at", legacy.get("created_at", datetime.now(timezone.utc)))
            object.__setattr__(self, "remediation", recommendation)
            object.__setattr__(self, "references", references)
            object.__setattr__(self, "tags", ())
            object.__setattr__(self, "metadata", {
                "confidence": legacy["confidence"].value,
                "status": status.value,
                "asset": asset,
                "impact": impact,
            })
            return

        required = (
            "id", "rule_id", "rule_name", "description", "severity",
            "source", "collector", "evidence_ids", "observed_at",
        )
        missing = [name for name in required if name not in kwargs]
        if missing:
            raise TypeError(f"Missing required Finding fields: {', '.join(missing)}")
        for name in required:
            object.__setattr__(self, name, kwargs[name])
        object.__setattr__(self, "remediation", kwargs.get("remediation"))
        object.__setattr__(self, "references", tuple(kwargs.get("references", ()) or ()))
        object.__setattr__(self, "tags", tuple(kwargs.get("tags", ()) or ()))
        object.__setattr__(self, "metadata", kwargs.get("metadata") or {})

    @property
    def title(self) -> str:
        return self.rule_name

    @property
    def confidence(self) -> Confidence:
        value = self.metadata.get("confidence", "high")
        return Confidence(value)

    @property
    def status(self) -> FindingStatus:
        value = self.metadata.get("status", "observed")
        return FindingStatus(value)

    @property
    def asset(self) -> str:
        return self.metadata.get("asset", "")

    @property
    def impact(self) -> str:
        return self.metadata.get("impact", self.description)

    @property
    def recommendation(self) -> str:
        return self.remediation or ""

    @classmethod
    def from_rule_and_evidence(
        cls,
        rule: Rule,
        evidence: Evidence,
        extra_metadata: Optional[dict] = None,
    ) -> Finding:
        """Crée un Finding depuis une règle et une preuve déclenchante."""
        return cls(
            id=f"finding_{uuid4().hex[:12]}",
            rule_id=rule.id,
            rule_name=rule.name,
            description=rule.description,
            severity=rule.severity,
            source=rule.source,
            collector=evidence.collector,
            evidence_ids=(evidence.id,),
            observed_at=datetime.now(timezone.utc),
            remediation=rule.remediation,
            references=rule.references,
            tags=rule.tags,
            metadata=extra_metadata or {},
        )

    @classmethod
    def from_rule_and_evidences(
        cls,
        rule: Rule,
        evidences: list[Evidence],
        extra_metadata: Optional[dict] = None,
    ) -> Finding:
        """Crée un Finding depuis une règle et plusieurs preuves (agrégation)."""
        return cls(
            id=f"finding_{uuid4().hex[:12]}",
            rule_id=rule.id,
            rule_name=rule.name,
            description=rule.description,
            severity=rule.severity,
            source=rule.source,
            collector=evidences[0].collector if evidences else rule.collectors[0],
            evidence_ids=tuple(e.id for e in evidences),
            observed_at=datetime.now(timezone.utc),
            remediation=rule.remediation,
            references=rule.references,
            tags=rule.tags,
            metadata=extra_metadata or {},
        )

    def to_dict(self) -> dict:
        """Sérialisation pour JSON."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "description": self.description,
            "severity": self.severity.value,
            "severity_label": self.severity.label,
            "severity_score": self.severity.score,
            "source": self.source,
            "collector": self.collector,
            "evidence_ids": list(self.evidence_ids),
            "observed_at": self.observed_at.isoformat(),
            "remediation": self.remediation,
            "references": list(self.references),
            "tags": list(self.tags),
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class FindingSummary:
    """Résumé agrégé des findings pour un scan."""

    total: int
    by_severity: dict[str, int]  # severity -> count
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    by_source: dict[str, int]  # source -> count
    by_rule: dict[str, int]  # rule_id -> count

    @property
    def max_severity(self) -> Severity:
        """Sévérité maximale trouvée."""
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
            if self.by_severity.get(sev.value, 0) > 0:
                return sev
        return Severity.INFO

    @property
    def risk_score(self) -> int:
        """Score de risque global (somme pondérée)."""
        weights = {
            Severity.CRITICAL: 20,
            Severity.HIGH: 10,
            Severity.MEDIUM: 5,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return sum(self.by_severity.get(sev.value, 0) * w for sev, w in weights.items())

    @property
    def max_severity_label(self) -> str:
        return self.max_severity.label

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "by_severity": self.by_severity,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "by_source": self.by_source,
            "by_rule": self.by_rule,
            "max_severity": self.max_severity.value,
            "max_severity_label": self.max_severity.label,
            "risk_score": self.risk_score,
        }


def summarize_findings(findings: list[Finding]) -> FindingSummary:
    """Génère un résumé agrégé d'une liste de findings."""
    by_severity: dict[str, int] = {}
    by_source: dict[str, int] = {}
    by_rule: dict[str, int] = {}

    for f in findings:
        sev_key = f.severity.value
        by_severity[sev_key] = by_severity.get(sev_key, 0) + 1
        by_source[f.source] = by_source.get(f.source, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1

    return FindingSummary(
        total=len(findings),
        by_severity=by_severity,
        critical_count=by_severity.get("critical", 0),
        high_count=by_severity.get("high", 0),
        medium_count=by_severity.get("medium", 0),
        low_count=by_severity.get("low", 0),
        info_count=by_severity.get("info", 0),
        by_source=by_source,
        by_rule=by_rule,
    )


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Déduplique les findings par (rule_id, source, collector).

    Garde le finding avec la sévérité la plus élevée.
    """
    seen: dict[tuple[str, str, str], Finding] = {}

    for f in findings:
        key = (f.rule_id, f.source, f.collector)
        if key not in seen or f.severity > seen[key].severity:
            seen[key] = f

    return list(seen.values())


def filter_findings_by_severity(findings: list[Finding], min_severity: Severity) -> list[Finding]:
    """Filtre les findings par sévérité minimale."""
    return [f for f in findings if f.severity >= min_severity]


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Trie les findings : sévérité décroissante, puis source, puis rule_id."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.score, f.source, f.rule_id),
    )


# === Compatibilité avec l'ancien système (pour migration progressive) ===
# Ces classes/enums sont gardées pour ne pas casser le code existant
# mais sont dépréciées - utiliser les nouvelles classes ci-dessus.

from enum import Enum


class FindingStatus(str, Enum):
    """Statut du constat (ancien modèle - déprécié)."""

    OBSERVED = "observed"
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    NOT_APPLICABLE = "not_applicable"


class Confidence(str, Enum):
    """Niveau de confiance (ancien modèle - déprécié)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# Anciennes règles de sévérité (dépréciées - utiliser DEFAULT_RULES dans severity.py)
SEVERITY_RULES: dict[str, dict] = {
    "tls_expired": {"title": "Certificat TLS expiré", "severity": Severity.CRITICAL},
    "tls_expiring_soon": {"title": "Certificat TLS expirant bientôt (< 30 jours)", "severity": Severity.HIGH},
    "tls_self_signed": {"title": "Certificat auto-signé", "severity": Severity.HIGH},
    "tls_weak_version": {"title": "Version TLS faible supportée (TLS 1.0/1.1)", "severity": Severity.MEDIUM},
    "tls_weak_cipher": {"title": "Suite de chiffrement faible supportée", "severity": Severity.MEDIUM},
    "tls_hostname_mismatch": {"title": "Certificat TLS ne correspond pas au nom d'hôte", "severity": Severity.HIGH},
    "missing_hsts": {"title": "En-tête HSTS absent", "severity": Severity.MEDIUM},
    "hsts_short_max_age": {"title": "HSTS max-age trop court (< 6 mois)", "severity": Severity.LOW},
    "missing_csp": {"title": "Content-Security-Policy absent", "severity": Severity.MEDIUM},
    "csp_unsafe_inline": {"title": "CSP autorise 'unsafe-inline' ou 'unsafe-eval'", "severity": Severity.MEDIUM},
    "missing_x_content_type_options": {"title": "X-Content-Type-Options: nosniff absent", "severity": Severity.LOW},
    "missing_frame_protection": {"title": "Protection anti-clickjacking absente", "severity": Severity.LOW},
    "missing_referrer_policy": {"title": "Referrer-Policy absent", "severity": Severity.INFO},
    "cors_wildcard_with_credentials": {"title": "CORS : Access-Control-Allow-Origin: * avec credentials", "severity": Severity.HIGH},
    "cors_overly_permissive": {"title": "CORS trop permissif", "severity": Severity.MEDIUM},
    "cookie_missing_secure": {"title": "Cookie de session sans attribut Secure", "severity": Severity.MEDIUM},
    "cookie_missing_httponly": {"title": "Cookie de session sans attribut HttpOnly", "severity": Severity.MEDIUM},
    "cookie_missing_samesite": {"title": "Cookie de session sans attribut SameSite", "severity": Severity.LOW},
    "cookie_samesite_none_no_secure": {"title": "Cookie SameSite=None sans Secure", "severity": Severity.HIGH},
    "server_header_disclosure": {"title": "Divulgation de version du serveur (Server header)", "severity": Severity.INFO},
    "x_powered_by_disclosure": {"title": "Divulgation de technologie (X-Powered-By)", "severity": Severity.INFO},
    "security_txt_missing": {"title": "Fichier security.txt absent", "severity": Severity.INFO},
    "dns_no_dnssec": {"title": "DNSSEC non activé", "severity": Severity.LOW},
    "dns_no_spf": {"title": "Enregistrement SPF absent", "severity": Severity.MEDIUM},
    "spf_all_softfail": {"title": "SPF utilise ~all (softfail) au lieu de -all (hardfail)", "severity": Severity.LOW},
    "dns_no_dmarc": {"title": "Enregistrement DMARC absent", "severity": Severity.MEDIUM},
    "dmarc_policy_none": {"title": "DMARC policy=none (monitoring seulement)", "severity": Severity.LOW},
    "dns_caa_missing": {"title": "Enregistrement CAA absent", "severity": Severity.INFO},
    "domain_expiring_soon": {"title": "Domaine expirant bientôt (< 60 jours)", "severity": Severity.HIGH},
    "domain_privacy_missing": {"title": "Protection de la vie privée WHOIS/RDAP absente", "severity": Severity.INFO},
}

for _rule in SEVERITY_RULES.values():
    _rule.setdefault("confidence", Confidence.HIGH)
    _rule.setdefault("impact", _rule["title"])
    _rule.setdefault("recommendation", "Corriger la configuration et valider après déploiement.")
    _rule.setdefault("references", ())


def get_severity_rule(rule_id: str) -> dict:
    """Récupère une règle de sévérité par son ID (ancien système - déprécié)."""
    if rule_id not in SEVERITY_RULES:
        raise KeyError(f"Règle de sévérité inconnue: {rule_id}. Règles disponibles: {sorted(SEVERITY_RULES.keys())}")
    return SEVERITY_RULES[rule_id]


# Ancien modèle Finding (déprécié) - gardé pour compatibilité
@dataclass(frozen=True, slots=True)
class LegacyFinding:
    """Ancien modèle Finding - DÉPRÉCIÉ, utiliser Finding ci-dessus."""

    id: str
    title: str
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    asset: str
    evidence_ids: tuple[str, ...]
    impact: str
    recommendation: str
    references: tuple[str, ...] = field(default_factory=tuple)
    code_location: Optional[str] = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "status": self.status.value,
            "asset": self.asset,
            "evidence_ids": list(self.evidence_ids),
            "impact": self.impact,
            "recommendation": self.recommendation,
            "references": list(self.references),
            "code_location": self.code_location,
            "created_at": self.created_at.isoformat(),
        }


def create_finding_from_rule(
    rule_id: str,
    asset: str,
    evidence_ids: list[str],
    status: FindingStatus = FindingStatus.OBSERVED,
    code_location: Optional[str] = None,
) -> LegacyFinding:
    """Crée un LegacyFinding à partir d'une règle déterministe (ancien système - déprécié)."""
    rule = get_severity_rule(rule_id)
    return LegacyFinding(
        id=rule_id,
        title=rule["title"],
        severity=rule["severity"],
        confidence=rule.get("confidence", Confidence.HIGH),
        status=status,
        asset=asset,
        evidence_ids=tuple(evidence_ids),
        impact=rule.get("impact", ""),
        recommendation=rule.get("recommendation", ""),
        references=rule.get("references", ()),
        code_location=code_location,
    )
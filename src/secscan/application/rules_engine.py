"""Moteur d'évaluation des règles - Phase 4.

Évalue les règles (Rule) contre les preuves (Evidence) collectées
et produit des Findings déterministes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Optional

from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.domain.finding import Finding, FindingSummary, deduplicate_findings, sort_findings, summarize_findings
from secscan.domain.severity import Rule, DEFAULT_RULES, Severity, get_rules_by_source


@dataclass(frozen=True, slots=True)
class RulesEngineConfig:
    """Configuration du moteur de règles."""

    enabled_rule_ids: Optional[set[str]] = None  # None = toutes les règles
    disabled_rule_ids: set[str] = frozenset()
    min_severity: Severity = Severity.INFO
    deduplicate: bool = True


class RulesEngine:
    """Moteur d'évaluation des règles de sécurité.

    Prend en entrée les preuves collectées par les scanners,
    applique les règles configurées, et produit des Findings.
    """

    def __init__(self, config: Optional[RulesEngineConfig] = None, custom_rules: Optional[list[Rule]] = None) -> None:
        self.config = config or RulesEngineConfig()
        self._rules = list(DEFAULT_RULES)
        if custom_rules:
            self._rules.extend(custom_rules)
        self._compile_rules()

    def _compile_rules(self) -> None:
        """Filtre et prépare les règles selon la configuration."""
        # Filtrer par enabled/disabled
        if self.config.enabled_rule_ids is not None:
            self._rules = [r for r in self._rules if r.id in self.config.enabled_rule_ids]

        self._rules = [r for r in self._rules if r.id not in self.config.disabled_rule_ids]

        # Filtrer par sévérité minimale
        self._rules = [r for r in self._rules if r.severity >= self.config.min_severity]

        # Grouper par source pour évaluation efficace
        self._rules_by_source: dict[str, list[Rule]] = {}
        for rule in self._rules:
            self._rules_by_source.setdefault(rule.source, []).append(rule)

    def evaluate(self, evidences: list[Evidence]) -> list[Finding]:
        """Évalue toutes les preuves contre les règles actives.

        Args:
            evidences: Liste des preuves collectées par les scanners.

        Returns:
            Liste des Findings détectés (dédupliqués et triés).
        """
        findings: list[Finding] = []

        # Grouper les preuves par source pour évaluation efficace
        evidences_by_source: dict[str, list[Evidence]] = {}
        for ev in evidences:
            evidences_by_source.setdefault(ev.source.value, []).append(ev)

        # Évaluer chaque source
        for source, source_evidences in evidences_by_source.items():
            rules = self._rules_by_source.get(source, [])
            if not rules:
                continue

            for evidence in source_evidences:
                # Parser la valeur brute (JSON)
                raw_parsed = self._parse_raw_value(evidence.value.raw)

                for rule in rules:
                    # Vérifier si le collecteur correspond
                    if evidence.collector not in rule.collectors:
                        continue

                    # Évaluer la condition
                    if rule.matches(evidence.metadata, raw_parsed):
                        # Créer le finding avec métadonnées contextuelles
                        extra_metadata = self._extract_rule_metadata(rule, evidence, raw_parsed)
                        finding = Finding.from_rule_and_evidence(rule, evidence, extra_metadata)
                        findings.append(finding)

        # Déduplication et tri
        if self.config.deduplicate:
            findings = deduplicate_findings(findings)

        return sort_findings(findings)

    def _parse_raw_value(self, raw_value: str) -> dict:
        """Parse la valeur brute (JSON) en dictionnaire."""
        try:
            return json.loads(raw_value)
        except json.JSONDecodeError:
            return {"raw": raw_value}

    def _extract_rule_metadata(self, rule: Rule, evidence: Evidence, raw_parsed: dict) -> dict:
        """Extrait des métadonnées contextuelles pour le finding."""
        metadata = {}

        # Métadonnées spécifiques selon la règle
        if rule.id == "tls-cert-expiring-soon" or rule.id == "tls-cert-expiring-warning":
            metadata["days_until_expiry"] = raw_parsed.get("days_until_expiry")

        elif rule.id == "rdap-domain-expiring-soon" or rule.id == "rdap-domain-expiring-warning":
            exp_date = raw_parsed.get("expiration_date")
            if exp_date:
                try:
                    from datetime import datetime, timezone
                    days = (datetime.fromisoformat(exp_date.replace("Z", "+00:00")) - datetime.now(timezone.utc)).days
                    metadata["days_until_expiry"] = days
                except Exception:
                    pass

        elif rule.id == "http-hsts-short":
            # Extraire max-age
            value = raw_parsed.get("value", "")
            match = re.search(r"max-age=(\d+)", value)
            if match:
                metadata["max_age"] = int(match.group(1))

        elif rule.id.startswith("http-cookie"):
            # Infos sur le cookie problématique
            cookies = raw_parsed.get("cookies", [])
            for cookie in cookies:
                if rule.id == "http-cookie-insecure" and not cookie.get("secure"):
                    metadata["cookie_name"] = cookie.get("name")
                    break
                elif rule.id == "http-cookie-no-httponly" and not cookie.get("httponly"):
                    metadata["cookie_name"] = cookie.get("name")
                    break
                elif rule.id == "http-cookie-lax-samesite":
                    samesite = cookie.get("samesite", "").lower()
                    if samesite not in ("strict", "lax"):
                        metadata["cookie_name"] = cookie.get("name")
                        metadata["samesite_value"] = samesite
                        break

        return metadata

    def get_summary(self, findings: list[Finding]) -> FindingSummary:
        """Génère un résumé des findings."""
        return summarize_findings(findings)

    def get_active_rules(self) -> list[Rule]:
        """Retourne la liste des règles actives."""
        return self._rules.copy()

    def get_rule_count(self) -> int:
        """Nombre de règles actives."""
        return len(self._rules)


# Instance par défaut pour usage simple
DEFAULT_ENGINE = RulesEngine()


async def evaluate_evidence_async(evidences: list[Evidence], engine: Optional[RulesEngine] = None) -> list[Finding]:
    """Fonction helper asynchrone pour évaluer des preuves."""
    engine = engine or DEFAULT_ENGINE
    # L'évaluation est CPU-bound, pas d'await nécessaire
    # Mais on garde la signature async pour cohérence
    return engine.evaluate(evidences)
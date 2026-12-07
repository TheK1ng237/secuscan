"""Scanner RDAP/WHOIS - Collecte informations d'enregistrement de domaine."""

from __future__ import annotations

from typing import Optional
import httpx
import json
from datetime import datetime, timezone

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.infrastructure.scanners.base import BaseScanner, BaseScannerConfig


class RDAPScanner(BaseScanner):
    """Scanner RDAP (Registration Data Access Protocol) avec fallback WHOIS.

    RDAP est le standard moderne qui remplace WHOIS pour les gTLDs depuis 2025.
    """

    def __init__(self, config: Optional[BaseScannerConfig] = None) -> None:
        super().__init__(config)
        self._client: Optional[httpx.AsyncClient] = None

    @property
    def name(self) -> str:
        return "rdap"

    @property
    def version(self) -> str:
        try:
            import httpx as _httpx
            return f"httpx/{_httpx.__version__}"
        except Exception:
            return "httpx/unknown"

    async def _get_client(self) -> httpx.AsyncClient:
        """Client HTTP partagé avec timeouts."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self._config.timeout_seconds),
                headers={"User-Agent": self._config.user_agent},
                follow_redirects=True,
            )
        return self._client

    async def _do_scan(self, target: Target, scope: Optional[Scope]) -> list[Evidence]:
        """Collecte les informations RDAP/WHOIS pour le domaine."""
        evidence_list: list[Evidence] = []

        # Extraire le domaine de la cible
        domain = self._extract_domain(target.host)
        if not domain:
            return evidence_list

        # 1. Essayer RDAP (standard moderne)
        rdap_evidence = await self._query_rdap(domain)
        if rdap_evidence:
            evidence_list.extend(rdap_evidence)

        # 2. Fallback WHOIS si RDAP échoue ou pour complément
        # Note: WHOIS en passif via serveur public (whois.iana.org ou registrar)
        # Pour le MVP, on documente seulement - l'implémentation complète viendra en v0.2+
        # avec un client WHOIS dédié (python-whois ou similar)

        return evidence_list

    def _extract_domain(self, host: str) -> Optional[str]:
        """Extrait le domaine enregistrable (eTLD+1) depuis un host."""
        # Pour le MVP, on suppose que le host est déjà un domaine
        # Une implémentation complète utiliserait publicsuffix2
        if host.replace(".", "").isdigit() or ":" in host:
            return None  # C'est une IP, pas de RDAP
        return host

    async def _query_rdap(self, domain: str) -> list[Evidence]:
        """Interroge le serveur RDAP pour un domaine."""
        evidence_list: list[Evidence] = []

        # Bootstrap RDAP : découvrir le serveur via IANA
        # Pour simplifier le MVP, on utilise directement rdap.org (bootstrap commun)
        # Une version complète ferait le bootstrap IANA
        rdap_url = f"https://rdap.org/domain/{domain}"

        try:
            client = await self._get_client()
            response = await client.get(rdap_url)

            if response.status_code == 404:
                # Domaine non trouvé dans RDAP
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.RDAP,
                        collector="rdap_domain",
                        raw_value=json.dumps({"domain": domain, "status": "not_found"}, ensure_ascii=False),
                        metadata={"domain": domain, "status": "not_found", "server": "rdap.org"},
                    )
                )
                return evidence_list

            response.raise_for_status()
            data = response.json()

            # Preuve brute complète
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_domain",
                    raw_value=json.dumps(data, ensure_ascii=False, sort_keys=True),
                    metadata={"domain": domain, "server": "rdap.org", "rdap_conforms": data.get("rdapConformance")},
                )
            )

            # Preuves structurées pour les règles de sévérité
            self._extract_rdap_fields(data, domain, evidence_list)

        except httpx.HTTPStatusError as e:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_domain",
                    raw_value=json.dumps({"domain": domain, "error": f"HTTP {e.response.status_code}"}, ensure_ascii=False),
                    metadata={"domain": domain, "error": f"HTTP {e.response.status_code}", "server": "rdap.org"},
                )
            )
        except Exception as e:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_domain",
                    raw_value=json.dumps({"domain": domain, "error": f"{type(e).__name__}: {e}"}, ensure_ascii=False),
                    metadata={"domain": domain, "error": str(e), "server": "rdap.org"},
                )
            )

        return evidence_list

    def _extract_rdap_fields(self, data: dict, domain: str, evidence_list: list[Evidence]) -> None:
        """Extrait les champs clés du RDAP pour les règles de sévérité."""
        # Dates d'expiration
        events = data.get("events", [])
        for event in events:
            if event.get("eventAction") in ("expiration", "registration expiration"):
                exp_date = event.get("eventDate")
                if exp_date:
                    evidence_list.append(
                        self._create_evidence(
                            source=EvidenceSource.RDAP,
                            collector="rdap_expiration",
                            raw_value=json.dumps({"domain": domain, "expiration_date": exp_date}, ensure_ascii=False),
                            metadata={"domain": domain, "field": "expiration_date", "value": exp_date},
                        )
                    )

        # Statut du domaine
        statuses = data.get("status", [])
        if statuses:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_status",
                    raw_value=json.dumps({"domain": domain, "statuses": statuses}, ensure_ascii=False),
                    metadata={"domain": domain, "field": "statuses", "values": statuses},
                )
            )

        # Entités (registrar, contacts)
        entities = data.get("entities", [])
        if entities:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_entities",
                    raw_value=json.dumps({"domain": domain, "entities": entities}, ensure_ascii=False),
                    metadata={"domain": domain, "field": "entities", "count": len(entities)},
                )
            )

            # Vérifier protection vie privée
            has_privacy = any(
                "privacy" in str(e).lower() or "proxy" in str(e).lower()
                for e in entities
            )
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_privacy",
                    raw_value=json.dumps({"domain": domain, "has_privacy_protection": has_privacy}, ensure_ascii=False),
                    metadata={"domain": domain, "field": "privacy_protection", "value": has_privacy},
                )
            )

        # Nameservers
        nameservers = data.get("nameservers", [])
        if nameservers:
            ns_list = [ns.get("ldhName") for ns in nameservers if ns.get("ldhName")]
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.RDAP,
                    collector="rdap_nameservers",
                    raw_value=json.dumps({"domain": domain, "nameservers": ns_list}, ensure_ascii=False),
                    metadata={"domain": domain, "field": "nameservers", "values": ns_list},
                )
            )

    async def check_availability(self) -> bool:
        """Vérifie la connectivité vers rdap.org."""
        try:
            client = await self._get_client()
            response = await client.get("https://rdap.org/", timeout=5.0)
            return response.status_code == 200
        except Exception:
            return False

    async def close(self) -> None:
        """Ferme le client HTTP."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
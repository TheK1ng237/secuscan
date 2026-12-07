"""Scanner DNS - Collecte enregistrements DNS (A, AAAA, MX, NS, TXT, CAA, DNSSEC, SPF, DMARC)."""

from __future__ import annotations

from typing import Optional
import dns.resolver
import dns.rdatatype
import dns.flags
import dns.message
import dns.query
import json
from datetime import datetime, timezone

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.infrastructure.scanners.base import BaseScanner, BaseScannerConfig


class DNSScanner(BaseScanner):
    """Scanner DNS passif - Résout les enregistrements standards + sécurité."""

    def __init__(self, config: Optional[BaseScannerConfig] = None) -> None:
        super().__init__(config)
        self._resolver = dns.resolver.Resolver()
        self._resolver.timeout = self._config.timeout_seconds
        self._resolver.lifetime = self._config.timeout_seconds

    @property
    def name(self) -> str:
        return "dns"

    @property
    def version(self) -> str:
        try:
            import dns
            return f"dnspython/{dns.__version__}"
        except Exception:
            return "dnspython/unknown"

    async def _do_scan(self, target: Target, scope: Optional[Scope]) -> list[Evidence]:
        """Collecte tous les enregistrements DNS pertinents."""
        evidence_list: list[Evidence] = []

        # Si la cible est une IP, pas de résolution DNS nécessaire
        if target.is_ip:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.DNS,
                    collector="dns_skip",
                    raw_value=json.dumps({"reason": "target_is_ip", "host": target.host}, ensure_ascii=False),
                    metadata={"skipped": True, "reason": "target_is_ip"},
                )
            )
            return evidence_list

        host = target.host

        # Enregistrements à collecter
        record_types = [
            ("A", dns.rdatatype.A),
            ("AAAA", dns.rdatatype.AAAA),
            ("MX", dns.rdatatype.MX),
            ("NS", dns.rdatatype.NS),
            ("TXT", dns.rdatatype.TXT),
            ("CAA", dns.rdatatype.CAA),
            ("CNAME", dns.rdatatype.CNAME),
        ]

        # Requêtes standards
        for name, rtype in record_types:
            try:
                records = await self._query_dns(host, rtype)
            except dns.exception.DNSException:
                records = []
            if records:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.DNS,
                        collector=f"dns_{name.lower()}",
                        raw_value=json.dumps({"host": host, "type": name, "records": records}, ensure_ascii=False),
                        metadata={"host": host, "record_type": name, "count": len(records)},
                    )
                )

        # SPF (dans TXT @)
        try:
            spf_records = await self._query_spf(host)
        except dns.exception.DNSException:
            spf_records = []
        if spf_records:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.DNS,
                    collector="dns_spf",
                    raw_value=json.dumps({"host": host, "spf_records": spf_records}, ensure_ascii=False),
                    metadata={"host": host, "record_type": "SPF", "count": len(spf_records)},
                )
            )

        # DMARC (dans TXT _dmarc)
        try:
            dmarc_records = await self._query_dmarc(host)
        except dns.exception.DNSException:
            dmarc_records = []
        if dmarc_records:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.DNS,
                    collector="dns_dmarc",
                    raw_value=json.dumps({"host": host, "dmarc_records": dmarc_records}, ensure_ascii=False),
                    metadata={"host": host, "record_type": "DMARC", "count": len(dmarc_records)},
                )
            )

        # DNSSEC (via DS au parent + validation)
        try:
            dnssec_info = await self._check_dnssec(host)
        except dns.exception.DNSException:
            dnssec_info = None
        if dnssec_info:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.DNS,
                    collector="dns_dnssec",
                    raw_value=json.dumps({"host": host, "dnssec": dnssec_info}, ensure_ascii=False),
                    metadata={"host": host, "record_type": "DNSSEC", **dnssec_info},
                )
            )

        return evidence_list

    async def _query_dns(self, host: str, rtype: int) -> list[str]:
        """Effectue une requête DNS asynchrone."""
        import asyncio
        loop = asyncio.get_event_loop()
        try:
            # Exécuter dans un thread car dnspython n'est pas async natif
            result = await loop.run_in_executor(None, self._sync_query, host, rtype)
            return result
        except Exception:
            return []

    def _sync_query(self, host: str, rtype: int) -> list[str]:
        """Requête DNS synchrone (exécutée dans thread pool)."""
        try:
            answers = self._resolver.resolve(host, rtype)
            return [str(rdata) for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return []
        except dns.exception.Timeout:
            return []
        except Exception:
            return []

    async def _query_spf(self, host: str) -> list[str]:
        """Récupère les enregistrements SPF (TXT @ contenant v=spf1)."""
        txt_records = await self._query_dns(host, dns.rdatatype.TXT)
        spf_records = []
        for record in txt_records:
            # Nettoyer les guillemets et vérifier v=spf1
            clean = record.strip('"')
            if clean.startswith("v=spf1"):
                spf_records.append(clean)
        return spf_records

    async def _query_dmarc(self, host: str) -> list[str]:
        """Récupère les enregistrements DMARC (TXT _dmarc.host)."""
        dmarc_host = f"_dmarc.{host}"
        txt_records = await self._query_dns(dmarc_host, dns.rdatatype.TXT)
        dmarc_records = []
        for record in txt_records:
            clean = record.strip('"')
            if clean.startswith("v=DMARC1"):
                dmarc_records.append(clean)
        return dmarc_records

    async def _check_dnssec(self, host: str) -> Optional[dict]:
        """Vérifie DNSSEC : présence d'enregistrements DS au parent + validation basique."""
        # Pour le MVP, on vérifie la présence de DS chez le parent
        # Une validation complète nécessiterait un resolver validant (unbound, etc.)
        try:
            # Extraire le domaine parent (ex: example.com -> com)
            parts = host.split(".")
            if len(parts) < 2:
                return None

            parent_domain = ".".join(parts[1:])  # TLD ou domaine parent

            # Requêter DS pour le domaine chez le parent
            ds_records = await self._query_dns(host, dns.rdatatype.DS)

            if not ds_records:
                return {"has_ds": False, "validated": False, "algorithm": None}

            # Analyser les algorithmes
            algorithms = set()
            for ds in ds_records:
                # Format: "key_tag algorithm digest_type digest"
                parts = ds.split()
                if len(parts) >= 2:
                    algorithms.add(parts[1])

            return {
                "has_ds": True,
                "validated": False,  # Validation complète non faite en passif
                "ds_count": len(ds_records),
                "algorithms": list(algorithms),
            }
        except Exception:
            return None
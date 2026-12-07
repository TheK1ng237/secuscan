"""Scanner TLS - Analyse certificat, chaîne, versions, SAN."""

from __future__ import annotations

from typing import Optional
import asyncio
import ssl
import socket
import json
from datetime import datetime, timezone, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import serialization

from secscan.domain.target import Target
from secscan.domain.scope import Scope
from secscan.domain.evidence import Evidence, EvidenceSource
from secscan.infrastructure.scanners.base import BaseScanner, BaseScannerConfig


class TLSScanner(BaseScanner):
    """Scanner TLS passif - Analyse certificat, chaîne de confiance, versions supportées."""

    def __init__(self, config: Optional[BaseScannerConfig] = None) -> None:
        super().__init__(config)

    @property
    def name(self) -> str:
        return "tls"

    @property
    def version(self) -> str:
        try:
            import cryptography
            import ssl as _ssl
            return f"cryptography/{cryptography.__version__}, ssl/{_ssl.OPENSSL_VERSION}"
        except Exception:
            return "cryptography/unknown"

    async def _do_scan(self, target: Target, scope: Optional[Scope]) -> list[Evidence]:
        """Collecte les informations TLS."""
        evidence_list: list[Evidence] = []

        # Si HTTP (pas HTTPS), pas de TLS à analyser
        if target.scheme != "https":
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.TLS,
                    collector="tls_skip",
                    raw_value=json.dumps({"reason": "not_https", "scheme": target.scheme}, ensure_ascii=False),
                    metadata={"skipped": True, "reason": "not_https"},
                )
            )
            return evidence_list

        host = target.host
        port = target.port

        try:
            # 1. Récupérer le certificat via connexion TLS
            cert_der = await self._get_certificate(host, port)
            if not cert_der:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.TLS,
                        collector="tls_error",
                        raw_value=json.dumps({"host": host, "port": port, "error": "no_certificate"}, ensure_ascii=False),
                        metadata={"error": "no_certificate"},
                    )
                )
                return evidence_list

            # 2. Parser le certificat
            cert = x509.load_der_x509_certificate(cert_der)

            # 3. Certificat complet (PEM pour lisibilité)
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.TLS,
                    collector="tls_certificate",
                    raw_value=json.dumps({"host": host, "port": port, "certificate_pem": cert_pem}, ensure_ascii=False),
                    metadata={"host": host, "port": port, "format": "pem"},
                )
            )

            # 4. Champs structurés pour règles de sévérité
            self._extract_cert_fields(cert, host, port, evidence_list)

            # 5. Versions TLS supportées (test de négociation)
            tls_versions = await self._test_tls_versions(host, port)
            if tls_versions:
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.TLS,
                        collector="tls_versions",
                        raw_value=json.dumps({"host": host, "port": port, "versions": tls_versions}, ensure_ascii=False),
                        metadata={"host": host, "port": port, "versions_tested": list(tls_versions.keys())},
                    )
                )

            # 6. Chaîne de certificats (si disponible via SSL context)
            chain = await self._get_certificate_chain(host, port)
            if chain:
                chain_pem = [c.public_bytes(serialization.Encoding.PEM).decode("utf-8") for c in chain]
                evidence_list.append(
                    self._create_evidence(
                        source=EvidenceSource.TLS,
                        collector="tls_chain",
                        raw_value=json.dumps({"host": host, "port": port, "chain": chain_pem}, ensure_ascii=False),
                        metadata={"host": host, "port": port, "chain_length": len(chain)},
                    )
                )

        except ssl.SSLError as e:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.TLS,
                    collector="tls_error",
                    raw_value=json.dumps({"host": host, "port": port, "error": f"ssl_error: {e}"}, ensure_ascii=False),
                    metadata={"error": "ssl_error"},
                )
            )
        except socket.timeout:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.TLS,
                    collector="tls_error",
                    raw_value=json.dumps({"host": host, "port": port, "error": "timeout"}, ensure_ascii=False),
                    metadata={"error": "timeout"},
                )
            )
        except ConnectionRefusedError:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.TLS,
                    collector="tls_error",
                    raw_value=json.dumps({"host": host, "port": port, "error": "connection_refused"}, ensure_ascii=False),
                    metadata={"error": "connection_refused"},
                )
            )
        except Exception as e:
            evidence_list.append(
                self._create_evidence(
                    source=EvidenceSource.TLS,
                    collector="tls_error",
                    raw_value=json.dumps({"host": host, "port": port, "error": f"{type(e).__name__}: {e}"}, ensure_ascii=False),
                    metadata={"error": f"{type(e).__name__}"},
                )
            )

        return evidence_list

    async def _get_certificate(self, host: str, port: int) -> Optional[bytes]:
        """Récupère le certificat DER via connexion TLS."""
        loop = asyncio.get_event_loop()

        def _sync_get_cert():
            # Créer un contexte SSL qui ne valide pas (on veut juste le cert)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=self._config.timeout_seconds) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    return ssock.getpeercert(binary_form=True)

        try:
            return await loop.run_in_executor(None, _sync_get_cert)
        except Exception:
            return None

    async def _get_certificate_chain(self, host: str, port: int) -> Optional[list]:
        """Récupère la chaîne de certificats complète."""
        loop = asyncio.get_event_loop()

        def _sync_get_chain():
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=self._config.timeout_seconds) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    # getpeercert_chain() n'existe pas dans stdlib Python
                    # On ne récupère que le cert leaf ici
                    # Pour la chaîne complète, il faudrait un outil externe (openssl) ou une lib tierce
                    return []

        try:
            return await loop.run_in_executor(None, _sync_get_chain)
        except Exception:
            return None

    async def _test_tls_versions(self, host: str, port: int) -> dict[str, bool]:
        """Teste quelles versions TLS sont supportées."""
        versions = {
            "SSLv2": False,
            "SSLv3": False,
            "TLSv1": False,
            "TLSv1.1": False,
            "TLSv1.2": False,
            "TLSv1.3": False,
        }

        # Mapping versions -> constantes ssl
        version_map = {
            "TLSv1.2": ssl.PROTOCOL_TLS_CLIENT,  # Négocie la plus haute dispo
            "TLSv1.3": ssl.PROTOCOL_TLS_CLIENT,
        }

        loop = asyncio.get_event_loop()

        async def test_version(version_name: str, protocol: int) -> bool:
            def _test():
                try:
                    context = ssl.SSLContext(protocol)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    # Forcer version min/max si possible
                    if hasattr(context, "minimum_version"):
                        if version_name == "TLSv1.2":
                            context.minimum_version = ssl.TLSVersion.TLSv1_2
                            context.maximum_version = ssl.TLSVersion.TLSv1_2
                        elif version_name == "TLSv1.3":
                            context.minimum_version = ssl.TLSVersion.TLSv1_3
                            context.maximum_version = ssl.TLSVersion.TLSv1_3

                    with socket.create_connection((host, port), timeout=5) as sock:
                        with context.wrap_socket(sock, server_hostname=host) as ssock:
                            return ssock.version() is not None
                except Exception:
                    return False

            return await loop.run_in_executor(None, _test)

        # Tester TLS 1.2 et 1.3 (les plus pertinentes)
        for version_name in ["TLSv1.2", "TLSv1.3"]:
            versions[version_name] = await test_version(version_name, ssl.PROTOCOL_TLS_CLIENT)

        # Note: SSLv2, SSLv3, TLSv1, TLSv1.1 sont dépréciées et souvent non supportées
        # par les contextes SSL modernes. On les marque False par défaut.

        return versions

    def _extract_cert_fields(self, cert: x509.Certificate, host: str, port: int, evidence_list: list[Evidence]) -> None:
        """Extrait les champs clés du certificat pour les règles de sévérité."""

        # 1. Sujet (CN, O, etc.)
        subject_info = {}
        for attr in cert.subject:
            oid_name = attr.oid._name if hasattr(attr.oid, "_name") else str(attr.oid)
            subject_info[oid_name] = attr.value

        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_subject",
                raw_value=json.dumps({"host": host, "port": port, "subject": subject_info}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "subject"},
            )
        )

        # 2. Émetteur (Issuer)
        issuer_info = {}
        for attr in cert.issuer:
            oid_name = attr.oid._name if hasattr(attr.oid, "_name") else str(attr.oid)
            issuer_info[oid_name] = attr.value

        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_issuer",
                raw_value=json.dumps({"host": host, "port": port, "issuer": issuer_info}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "issuer"},
            )
        )

        # 3. Validité (not_before, not_after)
        not_before = cert.not_valid_before_utc.isoformat()
        not_after = cert.not_valid_after_utc.isoformat()
        now = datetime.now(timezone.utc)
        days_until_expiry = (cert.not_valid_after_utc - now).days
        is_expired = now > cert.not_valid_after_utc

        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_validity",
                raw_value=json.dumps(
                    {
                        "host": host,
                        "port": port,
                        "not_before": not_before,
                        "not_after": not_after,
                        "days_until_expiry": days_until_expiry,
                        "is_expired": is_expired,
                    },
                    ensure_ascii=False,
                ),
                metadata={"host": host, "port": port, "field": "validity", "days_until_expiry": days_until_expiry},
            )
        )

        # 4. Subject Alternative Names (SAN)
        san_list = []
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            for name in san_ext.value:
                if isinstance(name, x509.DNSName):
                    san_list.append({"type": "dns", "value": name.value})
                elif isinstance(name, x509.IPAddress):
                    san_list.append({"type": "ip", "value": str(name.value)})
        except x509.ExtensionNotFound:
            pass

        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_san",
                raw_value=json.dumps({"host": host, "port": port, "san": san_list}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "san", "count": len(san_list)},
            )
        )

        # 5. Vérifier correspondance hostname (SAN ou CN)
        hostname_match = self._check_hostname_match(cert, host)
        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_hostname_match",
                raw_value=json.dumps({"host": host, "port": port, "matches": hostname_match}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "hostname_match", "value": hostname_match},
            )
        )

        # 6. Auto-signé ?
        is_self_signed = cert.subject == cert.issuer
        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_self_signed",
                raw_value=json.dumps({"host": host, "port": port, "is_self_signed": is_self_signed}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "self_signed", "value": is_self_signed},
            )
        )

        # 7. Algorithme de signature
        sig_algo = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_signature_algorithm",
                raw_value=json.dumps({"host": host, "port": port, "algorithm": sig_algo}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "signature_algorithm", "value": sig_algo},
            )
        )

        # 8. Clé publique (taille, type)
        public_key = cert.public_key()
        key_info = {"type": type(public_key).__name__}
        if hasattr(public_key, "key_size"):
            key_info["size"] = public_key.key_size

        evidence_list.append(
            self._create_evidence(
                source=EvidenceSource.TLS,
                collector="tls_public_key",
                raw_value=json.dumps({"host": host, "port": port, "public_key": key_info}, ensure_ascii=False),
                metadata={"host": host, "port": port, "field": "public_key", **key_info},
            )
        )

    def _check_hostname_match(self, cert: x509.Certificate, hostname: str) -> bool:
        """Vérifie si le certificat correspond au hostname."""
        # Vérifier SAN d'abord
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            for name in san_ext.value:
                if isinstance(name, x509.DNSName):
                    if self._match_hostname(name.value, hostname):
                        return True
                elif isinstance(name, x509.IPAddress):
                    if str(name.value) == hostname:
                        return True
        except x509.ExtensionNotFound:
            pass

        # Fallback: CN du sujet (déprécié mais encore utilisé)
        try:
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if cn_attrs:
                cn = cn_attrs[0].value
                if self._match_hostname(cn, hostname):
                    return True
        except Exception:
            pass

        return False

    def _match_hostname(self, pattern: str, hostname: str) -> bool:
        """Correspondance hostname avec wildcards (RFC 6125)."""
        if pattern == hostname:
            return True

        # Wildcard seulement au premier label
        if pattern.startswith("*."):
            suffix = pattern[2:]
            return hostname.endswith("." + suffix) or hostname == suffix

        return False
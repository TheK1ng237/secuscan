"""Validateur de cible renforcé - Anti-SSRF complet."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse
import ipaddress
import re
import socket
import asyncio


class ValidationError(ValueError):
    """Erreur de validation de cible."""
    pass


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """Cible validée avec informations de résolution."""
    url: str
    host: str
    port: int
    scheme: str
    is_ip: bool
    resolved_ips: tuple[str, ...]  # IPs résolues (pour anti DNS rebinding)
    validated_at: str  # ISO format


class TargetValidator:
    """Validateur de cible avec protection anti-SSRF multicouche.

    Protections :
    1. Validation syntaxique URL (schéma, host, port)
    2. Blocage hostnames interdits (localhost, etc.)
    3. Blocage IPs privées/interdites si IP directe
    4. Résolution DNS + validation des IPs résolues (anti DNS rebinding)
    5. Validation à chaque redirection (ré-implémentée dans RedirectValidator)
    """

    # Hostnames explicitement interdits
    FORBIDDEN_HOSTNAMES = frozenset({
        "localhost",
        "localhost.localdomain",
        "localhost6",
        "localhost6.localdomain6",
        "local",
        "broadcasthost",
    })

    # Réseaux IPv4 interdits (CIDR)
    FORBIDDEN_IPV4_NETWORKS = [
        ipaddress.IPv4Network("127.0.0.0/8"),      # Loopback
        ipaddress.IPv4Network("10.0.0.0/8"),       # RFC 1918
        ipaddress.IPv4Network("172.16.0.0/12"),    # RFC 1918
        ipaddress.IPv4Network("192.168.0.0/16"),   # RFC 1918
        ipaddress.IPv4Network("169.254.0.0/16"),   # Link-local
        ipaddress.IPv4Network("169.254.169.254/32"), # Métadonnées cloud
        ipaddress.IPv4Network("0.0.0.0/8"),        # "This network"
        ipaddress.IPv4Network("224.0.0.0/4"),      # Multicast
        ipaddress.IPv4Network("240.0.0.0/4"),      # Reserved
    ]

    # Réseaux IPv6 interdits (CIDR)
    FORBIDDEN_IPV6_NETWORKS = [
        ipaddress.IPv6Network("::1/128"),           # Loopback
        ipaddress.IPv6Network("fe80::/10"),         # Link-local
        ipaddress.IPv6Network("fc00::/7"),          # ULA (Unique Local Address)
        ipaddress.IPv6Network("::/128"),            # Unspecified
        ipaddress.IPv6Network("::ffff:0:0/96"),     # IPv4-mapped
        ipaddress.IPv6Network("ff00::/8"),          # Multicast
    ]

    def __init__(
        self,
        allowed_schemes: tuple[str, ...] = ("http", "https"),
        max_port: int = 65535,
        dns_timeout: float = 5.0,
    ) -> None:
        self.allowed_schemes = allowed_schemes
        self.max_port = max_port
        self.dns_timeout = dns_timeout

    def validate_url(self, url: str) -> ValidatedTarget:
        """Valide une URL complètement (synchrone, sans résolution DNS).

        Pour la validation complète avec résolution DNS, utiliser validate_url_async.
        """
        if not url or not isinstance(url, str):
            raise ValidationError("URL requise")

        parsed = urlparse(url.strip())

        # Schéma
        if parsed.scheme not in self.allowed_schemes:
            raise ValidationError(
                f"Schéma non supporté: {parsed.scheme}. "
                f"Autorisés: {', '.join(self.allowed_schemes)}"
            )

        # Hostname
        if not parsed.hostname:
            raise ValidationError("Nom d'hôte manquant dans l'URL")

        host = parsed.hostname.lower().rstrip(".")
        try:
            port = parsed.port if parsed.port is not None else (
                443 if parsed.scheme == "https" else 80
            )
        except ValueError as exc:
            raise ValidationError(f"Port invalide: {exc}") from exc

        # Port
        if not 1 <= port <= self.max_port:
            raise ValidationError(f"Port invalide: {port} (1-{self.max_port})")

        # Hostnames interdits
        if host in self.FORBIDDEN_HOSTNAMES:
            raise ValidationError(f"Cible interdite (hostname réservé): {host}")

        # Si IP directe, valider
        is_ip = self._is_ip_address(host)
        if is_ip:
            self._validate_ip_allowed(host)

        return ValidatedTarget(
            url=url.strip(),
            host=host,
            port=port,
            scheme=parsed.scheme,
            is_ip=is_ip,
            resolved_ips=(),
            validated_at="",  # Sera rempli par validate_url_async
        )

    async def validate_url_async(self, url: str) -> ValidatedTarget:
        """Valide une URL avec résolution DNS (anti DNS rebinding).

        Résout le hostname et vérifie que TOUTES les IPs résolues sont autorisées.
        """
        target = self.validate_url(url)

        if target.is_ip:
            # Déjà une IP, pas de résolution nécessaire
            return ValidatedTarget(
                url=target.url,
                host=target.host,
                port=target.port,
                scheme=target.scheme,
                is_ip=target.is_ip,
                resolved_ips=(target.host,),
                validated_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            )

        # Résoudre le hostname
        resolved_ips = await self._resolve_hostname(target.host)

        if not resolved_ips:
            raise ValidationError(f"Impossible de résoudre le hostname: {target.host}")

        # Valider CHAQUE IP résolue
        for ip in resolved_ips:
            self._validate_ip_allowed(ip)

        return ValidatedTarget(
            url=target.url,
            host=target.host,
            port=target.port,
            scheme=target.scheme,
            is_ip=target.is_ip,
            resolved_ips=tuple(resolved_ips),
            validated_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        )

    def _is_ip_address(self, host: str) -> bool:
        """Vérifie si c'est une adresse IP (IPv4 ou IPv6)."""
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _validate_ip_allowed(self, ip_str: str) -> None:
        """Valide qu'une IP n'est pas dans une plage interdite."""
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            raise ValidationError(f"Adresse IP invalide: {ip_str}")

        if ip.version == 4:
            for network in self.FORBIDDEN_IPV4_NETWORKS:
                if ip in network:
                    raise ValidationError(f"Cible interdite (IP privée/réservée): {ip_str} ∈ {network}")
        else:
            for network in self.FORBIDDEN_IPV6_NETWORKS:
                if ip in network:
                    raise ValidationError(f"Cible interdite (IP privée/réservée): {ip_str} ∈ {network}")

    async def _resolve_hostname(self, hostname: str) -> list[str]:
        """Résout un hostname en adresses IP (IPv4 + IPv6)."""
        loop = asyncio.get_event_loop()

        def _sync_resolve() -> list[str]:
            ips = []
            try:
                # getaddrinfo retourne IPv4 et IPv6
                for family, _, _, _, sockaddr in socket.getaddrinfo(
                    hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
                ):
                    ip = sockaddr[0]
                    # Normaliser IPv6 (enlever scope_id si présent)
                    if "%" in ip:
                        ip = ip.split("%")[0]
                    if ip not in ips:
                        ips.append(ip)
            except socket.gaierror:
                pass
            return ips

        try:
            return await asyncio.wait_for(
                loop.run_in_executor(None, _sync_resolve),
                timeout=self.dns_timeout,
            )
        except asyncio.TimeoutError:
            raise ValidationError(f"Timeout résolution DNS pour {hostname}")

    @classmethod
    def is_ip_private(cls, ip_str: str) -> bool:
        """Vérifie si une IP est privée/interdite (utilitaire statique)."""
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False

        if ip.version == 4:
            return any(ip in net for net in cls.FORBIDDEN_IPV4_NETWORKS)
        else:
            return any(ip in net for net in cls.FORBIDDEN_IPV6_NETWORKS)
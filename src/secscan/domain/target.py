"""Modèle Target - Cible d'audit validée."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
from urllib.parse import urlparse


class ValidationError(ValueError):
    """Erreur de validation de cible."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    url: str
    host: str
    port: int
    scheme: str
    is_ip: bool
    resolved_ips: tuple[str, ...] = ()
    validated_at: str = ""


@dataclass(frozen=True, slots=True)
class Target:
    url: str
    host: str
    port: int
    scheme: str
    is_ip: bool
    validated_at: datetime
    resolved_ips: tuple[str, ...] = ()

    @classmethod
    def from_url(cls, url: str, validate_dns: bool = False) -> Target:
        if not url or not isinstance(url, str):
            raise ValidationError("URL requise")

        parsed = urlparse(url.strip())
        if parsed.scheme not in ("http", "https"):
            raise ValidationError(
                f"Schéma non supporté: {parsed.scheme}. Utilisez http:// ou https://"
            )
        if not parsed.hostname:
            raise ValidationError("Nom d'hôte manquant dans l'URL")

        host = parsed.hostname.lower().rstrip(".")
        try:
            port = parsed.port if parsed.port is not None else (
                443 if parsed.scheme == "https" else 80
            )
        except ValueError as exc:
            raise ValidationError(f"Port invalide: {exc}") from exc

        if not 1 <= port <= 65535:
            raise ValidationError(f"Port invalide: {port} (1-65535)")

        forbidden_hostnames = {
            "localhost",
            "localhost.localdomain",
            "localhost6",
            "localhost6.localdomain6",
            "local",
            "broadcasthost",
        }
        if host in forbidden_hostnames:
            raise ValidationError(f"Cible interdite (hostname réservé, loopback): {host}")

        is_ip = _is_ip_address(host)
        if is_ip:
            _validate_ip_allowed(host)

        return cls(
            url=url.strip(),
            host=host,
            port=port,
            scheme=parsed.scheme,
            is_ip=is_ip,
            validated_at=datetime.now(timezone.utc),
            resolved_ips=(host,) if validate_dns and is_ip else (),
        )

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "is_ip": self.is_ip,
            "validated_at": self.validated_at.isoformat(),
            "resolved_ips": list(self.resolved_ips),
        }

    def __str__(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_ip_allowed(ip_str: str) -> None:
    ip = ipaddress.ip_address(ip_str)
    if ip.version == 4:
        networks = (
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network("0.0.0.0/8"),
            ipaddress.ip_network("224.0.0.0/4"),
            ipaddress.ip_network("240.0.0.0/4"),
        )
    else:
        networks = (
            ipaddress.ip_network("::1/128"),
            ipaddress.ip_network("fe80::/10"),
            ipaddress.ip_network("fc00::/7"),
            ipaddress.ip_network("::/128"),
        )

    for network in networks:
        if ip in network:
            if ip.version == 6 and ip in ipaddress.ip_network("::1/128"):
                raise ValidationError(f"Cible interdite (IP privée/réservée loopback): {ip_str}")
            if ip.version == 6 and ip in ipaddress.ip_network("fe80::/10"):
                raise ValidationError(f"Cible interdite (IP privée/réservée link-local): {ip_str}")
            if ip.version == 6 and ip in ipaddress.ip_network("fc00::/7"):
                raise ValidationError(f"Cible interdite (IP privée/réservée ULA): {ip_str}")
            raise ValidationError(f"Cible interdite (IP privée/réservée): {ip_str} ∈ {network}")


def _validate_ip_not_private(ip_str: str) -> None:
    _validate_ip_allowed(ip_str)


__all__ = ["Target", "ValidatedTarget", "ValidationError"]

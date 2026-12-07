"""Modèle Scope - Périmètre d'audit avec preuve de contrôle DNS."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import yaml

from pydantic import BaseModel, Field, field_validator


class ScopeConfig(BaseModel):
    """Configuration du périmètre (désérialisée depuis scope.yaml)."""

    target: str = Field(..., description="URL cible (ex: https://example.com)")
    allow_active: bool = Field(default=False, description="Autoriser les tests actifs")
    dns_txt_token: Optional[str] = Field(default=None, description="Jeton DNS TXT prouvant le contrôle du domaine")
    subdomains: list[str] = Field(default_factory=list, description="Sous-domaines explicitement autorisés")
    notes: Optional[str] = Field(default=None, description="Notes libres")

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        if not v or not v.startswith(("http://", "https://")):
            raise ValueError("target doit commencer par http:// ou https://")
        return v


@dataclass(frozen=True, slots=True)
class Scope:
    """Périmètre d'audit validé avec preuve de contrôle.

    Attributes:
        target: Cible principale validée.
        allow_active: True si tests actifs autorisés (requiert dns_txt_token valide).
        dns_txt_token: Jeton TXT attendu dans l'enregistrement DNS.
        subdomains: Liste des sous-domaines autorisés (vide = aucun).
        dns_txt_verified: True si le jeton TXT a été vérifié à l'exécution.
        loaded_at: Horodatage de chargement.
    """

    target: str
    allow_active: bool
    dns_txt_token: Optional[str]
    subdomains: tuple[str, ...]
    dns_txt_verified: bool = False
    loaded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @classmethod
    def from_file(cls, path: Path) -> Scope:
        """Charge le périmètre depuis un fichier YAML.

        Args:
            path: Chemin vers scope.yaml.

        Returns:
            Scope validé.

        Raises:
            FileNotFoundError: Si le fichier n'existe pas.
            ValueError: Si la configuration est invalide.
        """
        if not path.exists():
            raise FileNotFoundError(f"Fichier de périmètre introuvable: {path}")

        with path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not data:
            raise ValueError("Fichier scope.yaml vide")

        config = ScopeConfig(**data)

        # Les sous-domaines sont convertis en tuple pour l'immutabilité
        subdomains = tuple(s.lower().strip() for s in config.subdomains if s.strip())

        return cls(
            target=config.target,
            allow_active=config.allow_active,
            dns_txt_token=config.dns_txt_token,
            subdomains=subdomains,
        )

    def is_subdomain_allowed(self, host: str) -> bool:
        """Vérifie si un sous-domaine est dans le périmètre autorisé.

        Args:
            host: Nom d'hôte à vérifier.

        Returns:
            True si le host est la cible principale ou un sous-domaine autorisé.
        """
        target_host = self.target.split("://")[-1].split("/")[0].split(":")[0].lower()
        host_lower = host.lower()

        if host_lower == target_host:
            return True

        return any(host_lower == sd or host_lower.endswith(f".{sd}") for sd in self.subdomains)

    def to_dict(self) -> dict:
        """Sérialisation pour JSON."""
        return {
            "target": self.target,
            "allow_active": self.allow_active,
            "dns_txt_token": self.dns_txt_token,
            "subdomains": list(self.subdomains),
            "dns_txt_verified": self.dns_txt_verified,
            "loaded_at": self.loaded_at.isoformat(),
        }


def create_scope_template(path: Path, target_url: str) -> None:
    """Crée un fichier scope.yaml modèle.

    Args:
        path: Chemin de destination.
        target_url: URL cible pour pré-remplir.
    """
    template = f"""# Périmètre d'audit pour {target_url}
# Remplissez ce fichier et placez-le à la racine du projet ou passez --scope

target: "{target_url}"

# Tests actifs (nmap, nuclei, ZAP, etc.)
# REQUIERT : allow_active: true ET dns_txt_token défini ET vérification DNS réussie
allow_active: false

# Jeton DNS TXT prouvant le contrôle du domaine
# Créez un enregistrement TXT sur _secscan-challenge.<domaine> avec cette valeur
# Exemple: _secscan-challenge.example.com TXT "secscan-abc123xyz"
dns_txt_token: ""

# Sous-domaines explicitement autorisés pour les tests actifs
# (les sous-domaines découverts ne sont PAS autorisés d'office)
subdomains: []
  # - "api.example.com"
  # - "staging.example.com"

# Notes libres
notes: ""
"""
    path.write_text(template, encoding="utf-8")
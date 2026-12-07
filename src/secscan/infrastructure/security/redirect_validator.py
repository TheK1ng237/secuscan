"""Validateur de redirections - Anti SSRF via redirection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse
import ipaddress

from secscan.infrastructure.security.target_validator import TargetValidator, ValidationError, ValidatedTarget


@dataclass(frozen=True, slots=True)
class RedirectStep:
    """Une étape de redirection."""
    url: str
    status_code: int
    headers: dict
    validated_target: Optional[ValidatedTarget] = None
    error: Optional[str] = None


class RedirectValidator:
    """Valide une chaîne de redirections pour prévenir les attaques SSRF.

    Règles :
    - Schémas autorisés seulement (http/https)
    - Chaque URL de redirection validée comme une cible normale
    - Blocage si redirection vers IP privée/interdite
    - Limite du nombre de redirections (par défaut 10)
    - Détection de boucles de redirection
    """

    def __init__(
        self,
        target_validator: Optional[TargetValidator] = None,
        max_redirects: int = 10,
        allowed_schemes: tuple[str, ...] = ("http", "https"),
    ) -> None:
        self.target_validator = target_validator or TargetValidator(allowed_schemes=allowed_schemes)
        self.max_redirects = max_redirects
        self.allowed_schemes = allowed_schemes

    def validate_redirect_chain(self, redirect_chain: list[dict]) -> list[RedirectStep]:
        """Valide une chaîne de redirection complète.

        Args:
            redirect_chain: Liste de dicts avec url, status_code, headers

        Returns:
            Liste de RedirectStep validés.

        Raises:
            ValidationError: Si une redirection est invalide/ interdite.
        """
        if len(redirect_chain) > self.max_redirects + 1:  # +1 pour la réponse finale
            raise ValidationError(
                f"Trop de redirections: {len(redirect_chain) - 1} > {self.max_redirects}"
            )

        steps = []
        seen_urls = set()

        for i, redirect in enumerate(redirect_chain):
            url = redirect.get("url", "")
            status_code = redirect.get("status_code", 0)
            headers = redirect.get("headers", {})

            location = str(headers.get("location", ""))
            if location:
                normalized_location = self._normalize_url(location)
                if normalized_location in seen_urls:
                    raise ValidationError(f"Boucle de redirection détectée: {location}")

            # Détection de boucle
            normalized_url = self._normalize_url(url)
            if normalized_url in seen_urls:
                raise ValidationError(f"Boucle de redirection détectée: {url}")
            seen_urls.add(normalized_url)

            # Valider l'URL de redirection
            try:
                validated = self.target_validator.validate_url(url)
                step = RedirectStep(
                    url=url,
                    status_code=status_code,
                    headers=headers,
                    validated_target=validated,
                )
            except ValidationError as e:
                step = RedirectStep(
                    url=url,
                    status_code=status_code,
                    headers=headers,
                    error=str(e),
                )
                # On enregistre l'erreur mais on continue pour audit
                # Le scanner décidera s'il faut échouer

            steps.append(step)

        return steps

    async def validate_redirect_chain_async(self, redirect_chain: list[dict]) -> list[RedirectStep]:
        """Valide avec résolution DNS pour chaque étape (anti DNS rebinding)."""
        if len(redirect_chain) > self.max_redirects + 1:
            raise ValidationError(
                f"Trop de redirections: {len(redirect_chain) - 1} > {self.max_redirects}"
            )

        steps = []
        seen_urls = set()

        for redirect in redirect_chain:
            url = redirect.get("url", "")
            status_code = redirect.get("status_code", 0)
            headers = redirect.get("headers", {})

            normalized_url = self._normalize_url(url)
            if normalized_url in seen_urls:
                raise ValidationError(f"Boucle de redirection détectée: {url}")
            seen_urls.add(normalized_url)

            try:
                validated = await self.target_validator.validate_url_async(url)
                step = RedirectStep(
                    url=url,
                    status_code=status_code,
                    headers=headers,
                    validated_target=validated,
                )
            except ValidationError as e:
                step = RedirectStep(
                    url=url,
                    status_code=status_code,
                    headers=headers,
                    error=str(e),
                )

            steps.append(step)

        return steps

    def _normalize_url(self, url: str) -> str:
        """Normalise une URL pour comparaison (sans fragment, query triée)."""
        try:
            parsed = urlparse(url)
            # Reconstruire sans fragment, query triée
            query = "&".join(sorted(parsed.query.split("&"))) if parsed.query else ""
            return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query}"
        except Exception:
            return url

    @staticmethod
    def is_redirect_status(status_code: int) -> bool:
        """Vérifie si un code de statut est une redirection."""
        return status_code in (301, 302, 303, 307, 308)

    @staticmethod
    def extract_location(headers: dict) -> Optional[str]:
        """Extrait l'URL de redirection depuis les headers."""
        # Location header (standard)
        location = headers.get("location") or headers.get("Location")
        if location:
            return location.strip()
        return None
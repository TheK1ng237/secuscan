"""Configuration centralisée via pydantic-settings."""

from __future__ import annotations

from pathlib import Path
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration de l'application.

    Charge depuis .env (via python-dotenv) et variables d'environnement.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- IA (Gemini) ---
    gemini_api_key: str = Field(default="", description="Clé API Gemini (optionnel, requis pour --ai)")
    gemini_model: str = Field(default="gemini-3.8-flash", description="Modèle Gemini à utiliser")

    # --- Logging ---
    log_level: str = Field(default="INFO", description="Niveau de log (DEBUG, INFO, WARNING, ERROR)")

    # --- Rapports ---
    reports_dir: Path = Field(default=Path("./reports"), description="Répertoire des rapports générés")

    # --- Scan ---
    scan_timeout: int = Field(default=120, description="Timeout global par scan (secondes)")
    scan_concurrency: int = Field(default=5, description="Concurrence max pour collecteurs parallèles")
    scan_rate_limit: float = Field(default=10.0, description="Limite de débit (requêtes par seconde)")

    # --- Sécurité ---
    allowed_schemes: tuple[str, ...] = Field(
        default=("http", "https"),
        description="Schéma d'URL autorisés",
    )

    # --- Développement ---
    debug: bool = Field(default=False, description="Mode debug (plus de logs, pas de masquage en console)")

    def __post_init__(self) -> None:
        # Créer le répertoire des rapports
        self.reports_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Retourne l'instance unique de Settings (singleton)."""
    return Settings()
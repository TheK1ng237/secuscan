"""Rate limiting - Token Bucket pour contrôle de débit."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TokenBucketRateLimiter:
    """Rate limiter Token Bucket thread-safe pour asyncio.

    Garantit un débit moyen constant avec burst contrôlé.
    """

    rate: float  # tokens par seconde
    burst: int = 1  # tokens max dans le bucket (burst)
    _tokens: float = field(init=False, default=0.0)
    _last_update: float = field(init=False, default=0.0)
    _lock: asyncio.Lock = field(init=False, default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        if self.rate <= 0:
            raise ValueError("rate doit être > 0")
        if self.burst <= 0:
            raise ValueError("burst doit être > 0")
        self._tokens = float(self.burst)
        self._last_update = time.monotonic()

    async def acquire(self, tokens: int = 1) -> None:
        """Acquiert des tokens (bloque jusqu'à disponibilité)."""
        if tokens <= 0:
            return

        async with self._lock:
            while True:
                self._refill()
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return

                # Calculer le temps d'attente
                deficit = tokens - self._tokens
                wait_time = deficit / self.rate
                # Attendre un peu moins pour éviter le busy-wait
                await asyncio.sleep(min(wait_time, 0.1))

    async def try_acquire(self, tokens: int = 1) -> bool:
        """Tente d'acquérir des tokens sans bloquer.

        Returns:
            True si acquis, False sinon.
        """
        if tokens <= 0:
            return True

        async with self._lock:
            self._refill()
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False

    def _refill(self) -> None:
        """Remplit le bucket selon le temps écoulé."""
        now = time.monotonic()
        elapsed = now - self._last_update
        self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
        self._last_update = now

    def available_tokens(self) -> float:
        """Retourne le nombre de tokens disponibles (sans bloquer)."""
        self._refill()
        return self._tokens

    def reset(self) -> None:
        """Remet le bucket à l'état initial (plein)."""
        self._tokens = float(self.burst)
        self._last_update = time.monotonic()


class GlobalRateLimiter:
    """Gestionnaire de rate limiters globaux par hôte/cible."""

    def __init__(self, default_rate: float = 10.0, default_burst: int = 5) -> None:
        self.default_rate = default_rate
        self.default_burst = default_burst
        self._limiters: dict[str, TokenBucketRateLimiter] = {}
        self._lock = asyncio.Lock()

    def _get_key(self, host: str, port: int) -> str:
        return f"{host}:{port}"

    async def get_limiter(self, host: str, port: int) -> TokenBucketRateLimiter:
        """Récupère ou crée un rate limiter pour un hôte:port."""
        key = self._get_key(host, port)
        async with self._lock:
            if key not in self._limiters:
                self._limiters[key] = TokenBucketRateLimiter(
                    rate=self.default_rate,
                    burst=self.default_burst,
                )
            return self._limiters[key]

    async def acquire(self, host: str, port: int, tokens: int = 1) -> None:
        """Acquiert des tokens pour un hôte:port."""
        limiter = await self.get_limiter(host, port)
        await limiter.acquire(tokens)

    async def try_acquire(self, host: str, port: int, tokens: int = 1) -> bool:
        """Tente d'acquérir sans bloquer."""
        limiter = await self.get_limiter(host, port)
        return await limiter.try_acquire(tokens)

    def reset_host(self, host: str, port: int) -> None:
        """Remet à zéro le limiter pour un hôte."""
        key = self._get_key(host, port)
        if key in self._limiters:
            self._limiters[key].reset()

    def reset_all(self) -> None:
        """Remet à zéro tous les limiters."""
        for limiter in self._limiters.values():
            limiter.reset()
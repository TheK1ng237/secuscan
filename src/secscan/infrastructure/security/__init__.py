"""Module sécurité - Anti-SSRF, validation, rate limiting, masquage."""

from secscan.infrastructure.security.target_validator import TargetValidator, ValidationError, ValidatedTarget
from secscan.infrastructure.security.rate_limiter import TokenBucketRateLimiter, GlobalRateLimiter
from secscan.infrastructure.security.redirect_validator import RedirectValidator, RedirectStep
from secscan.infrastructure.security.masking import EnhancedMasking, DEFAULT_MASKING, MaskingRule

__all__ = [
    "TargetValidator",
    "ValidationError",
    "ValidatedTarget",
    "TokenBucketRateLimiter",
    "GlobalRateLimiter",
    "RedirectValidator",
    "RedirectStep",
    "EnhancedMasking",
    "DEFAULT_MASKING",
    "MaskingRule",
]
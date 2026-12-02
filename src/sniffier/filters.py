"""Request selection; exclusions always take precedence over inclusions."""

from __future__ import annotations

from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from pydantic import Field

from .models import Model


class CaptureFilter(Model):
    domains: list[str] = Field(default_factory=list)
    exclude_domains: list[str] = Field(default_factory=list)
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    resource_types: list[str] = Field(default_factory=lambda: ["xhr", "fetch"])

    def allows(self, url: str, resource_type: str) -> bool:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()

        def domain_matches(domain: str) -> bool:
            domain = domain.lower().rstrip(".")
            return host.rstrip(".") == domain or host.rstrip(".").endswith("." + domain)

        return (
            parts.scheme in {"http", "https"}
            and ("*" in self.resource_types or resource_type in self.resource_types)
            and (not self.domains or any(map(domain_matches, self.domains)))
            and not any(map(domain_matches, self.exclude_domains))
            and (not self.include or any(fnmatchcase(url, p) for p in self.include))
            and not any(fnmatchcase(url, p) for p in self.exclude)
        )

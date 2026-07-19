"""Casos de uso comunes: carga, normalizacion, estadisticas y exportacion."""
from __future__ import annotations
import json
import logging
import re
from collections import Counter
from pathlib import Path
from .models import Finding
LOGGER = logging.getLogger(__name__)

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,}$")

class Service:
    """Base reutilizable para adaptadores especificos de cada herramienta."""
    def inspect(self, target: Path) -> list[Finding]:
        if not target.exists(): raise FileNotFoundError(target)
        findings: list[Finding] = []
        for raw in target.read_text(encoding="utf-8", errors="ignore").splitlines():
            domain = raw.strip()
            if not domain or domain.startswith("#"):
                continue
            if not DOMAIN_RE.match(domain):
                findings.append(Finding(category="invalid_domain", value=domain, source=str(target), severity="low"))
                continue
            tld = domain.rsplit(".", 1)[-1].lower()
            suspicious = domain.startswith("xn--") or domain.count("-") >= 4
            if suspicious:
                findings.append(Finding(category="suspicious_domain", value=domain, source=str(target), severity="high"))
            else:
                findings.append(Finding(category="domain", value=f"{domain} (tld={tld})", source=str(target), severity="info"))
        return findings
    @staticmethod
    def export(findings: list[Finding], destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps([item.to_dict() for item in findings], indent=2) + "\n", encoding="utf-8")
    @staticmethod
    def stats(findings: list[Finding]) -> dict[str, object]:
        return {"total": len(findings), "by_category": dict(Counter(item.category for item in findings)), "by_severity": dict(Counter(item.severity for item in findings))}

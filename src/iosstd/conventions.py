"""Naming conventions.

Every organisation-specific string lives here and nowhere else. The defaults are
deliberately generic: set ``org`` to your own short code (e.g. ``ACME``) and the
whole scheme follows. Nothing in this package hardcodes a company name.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict, replace as _replace
from pathlib import Path
from typing import Any, Dict, List

CaseStyle = str  # "upper" | "lower" | "original"


@dataclass(frozen=True)
class NamingConventions:
    """Templates used to build standardised object names.

    Names are assembled from a prefix, the organisation code, the peer
    (third-party) name and a direction component, e.g.::

        PL-ACME-TO-PARTNER      prefix-list, our side -> partner
        RM-PARTNER-TO-ACME-IN   route-map applied inbound from the partner
    """

    org: str = "ORG"

    # Object-type prefixes
    route_map_prefix: str = "RM"
    prefix_list_prefix: str = "PL"
    acl_prefix: str = "ACL"
    nat_pool_prefix: str = "NATPOOL"
    ike_profile_prefix: str = "IKE2-PROF"
    ike_key_prefix: str = "IKE2-KEY"
    ipsec_profile_prefix: str = "IPSEC-PROF"
    transform_set_prefix: str = "TS"

    # Direction components
    in_component: str = "IN"
    out_component: str = "OUT"
    internal_in_component: str = "INT-IN"
    internal_out_component: str = "INT-OUT"
    nat_component: str = "NAT"
    default_route_component: str = "DEFAULT-ROUTE"
    generic_component: str = "GENERIC"

    # Description markers that identify an *internal* BGP peer. The original
    # tool hardcoded a single site-specific token; this is now a list you own.
    internal_peer_markers: List[str] = field(default_factory=lambda: ["INT-LSW", "LSW", "INTERNAL"])

    def to_org(self) -> str:
        """Direction component meaning 'towards us'."""
        return f"TO-{self.org}"

    def from_org(self) -> str:
        """Direction component meaning 'from us, outbound'."""
        return f"{self.org}-TO"

    def cased(self, value: str, case_style: CaseStyle) -> str:
        if case_style == "upper":
            return value.upper()
        if case_style == "lower":
            return value.lower()
        return value

    # ---- persistence -------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NamingConventions":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def load(cls, path: str | Path) -> "NamingConventions":
        p = Path(path)
        if not p.exists():
            return cls()
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    def with_overrides(self, **kwargs: Any) -> "NamingConventions":
        return _replace(self, **kwargs)


DEFAULT_CONVENTIONS = NamingConventions()

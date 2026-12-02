"""iosstd — standardise Cisco IOS configuration object naming.

Public API::

    from iosstd import standardize_config, slice_by_vrf, NamingConventions
"""
from .conventions import NamingConventions, DEFAULT_CONVENTIONS
from .models import ChangeScript, Replacement, VrfSlice, StandardizeResult, SharedObject, WholeConfigResult
from .discovery import discover_vrfs, classify_bgp_peers, analyse_prefix_list_usage
from .slicing import slice_by_vrf
from .standardize import standardize_config, standardize_whole_config
from .redact import redact_secrets
from .changes import build_change_script

__version__ = "0.1.0"

__all__ = [
    "NamingConventions", "DEFAULT_CONVENTIONS",
    "Replacement", "VrfSlice", "StandardizeResult", "SharedObject",
    "discover_vrfs", "classify_bgp_peers", "analyse_prefix_list_usage",
    "slice_by_vrf", "standardize_config", "standardize_whole_config", "WholeConfigResult",
    "ChangeScript", "build_change_script", "redact_secrets",
]

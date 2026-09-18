"""iosstd — standardise Cisco IOS configuration object naming.

Public API::

    from iosstd import standardize_config, slice_by_vrf, NamingConventions
"""
from .conventions import NamingConventions, DEFAULT_CONVENTIONS
from .models import Replacement, VrfSlice, StandardizeResult, SharedObject, WholeConfigResult
from .discovery import discover_vrfs, classify_bgp_peers, analyse_prefix_list_usage
from .slicing import slice_by_vrf
from .standardize import standardize_config, standardize_whole_config

__version__ = "0.1.0"

__all__ = [
    "NamingConventions", "DEFAULT_CONVENTIONS",
    "Replacement", "VrfSlice", "StandardizeResult", "SharedObject",
    "discover_vrfs", "classify_bgp_peers", "analyse_prefix_list_usage",
    "slice_by_vrf", "standardize_config", "standardize_whole_config", "WholeConfigResult",
]

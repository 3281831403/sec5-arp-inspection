"""Public interface for the sec5-arp-inspection exercise."""

from .arp import (
    batch_check,
    canonical_mac,
    check_binding,
    detect_spoof,
    parse_arp,
    update_table,
)

__all__ = [
    "parse_arp",
    "canonical_mac",
    "check_binding",
    "detect_spoof",
    "update_table",
    "batch_check",
]
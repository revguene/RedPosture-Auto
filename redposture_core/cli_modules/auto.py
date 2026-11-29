"""CLI configuration for the automatic discovery/router command."""

from __future__ import annotations

import argparse
from typing import Any


def configure_auto_parser(
    parser: argparse.ArgumentParser,
    *,
    add_output_flags: Any,
    add_log_flag: Any,
    add_scan_host_flags: Any,
) -> None:
    parser.description = (
        "Discover open TCP ports with Nmap, identify services, "
        "route supported endpoints to RedPosture modules, "
        "and report unsupported/unknown endpoints."
    )

    add_scan_host_flags(parser)
    add_output_flags(parser)
    add_log_flag(parser)

    parser.add_argument(
        "--nmap",
        dest="nmap_path",
        default="nmap",
        metavar="path",
        help="Nmap executable path (default: nmap).",
    )

    parser.add_argument(
        "--min-rate",
        dest="nmap_min_rate",
        type=int,
        default=3000,
        metavar="pps",
        help="Nmap minimum packet rate for the TCP discovery scan.",
    )

    parser.add_argument(
        "--version-light",
        dest="nmap_version_light",
        action="store_true",
        default=True,
        help="Use Nmap --version-light for service detection.",
    )

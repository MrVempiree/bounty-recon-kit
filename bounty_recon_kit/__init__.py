"""bounty-recon-kit — bug-bounty recon pipeline CLI.

One command, one authorized target domain: enumerate subdomains from a
wordlist, probe the live ones, fingerprint their tech, and surface
redirect parameters — then rank the targets worth looking at first.

Read-only by design: no exploitation, no mass scanning, one domain.
"""

__version__ = "0.1.0"
__author__ = "Lavish Gangwar"

from .recon import (
    REDIRECT_PARAMS,
    DEFAULT_WORDLIST,
    detect_tech,
    enumerate_subdomains,
    find_redirect_params,
    is_in_scope,
    load_wordlist,
    probe,
    rank_results,
    run_pipeline,
)

__all__ = [
    "REDIRECT_PARAMS",
    "DEFAULT_WORDLIST",
    "detect_tech",
    "enumerate_subdomains",
    "find_redirect_params",
    "is_in_scope",
    "load_wordlist",
    "probe",
    "rank_results",
    "run_pipeline",
]

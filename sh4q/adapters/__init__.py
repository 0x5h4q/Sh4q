"""Contracts for future external reconnaissance-tool adapters."""

from .interface import AdapterContext, ExternalToolAdapter
from .plugin import ExternalAdapterPlugin
from .subfinder import SubfinderAdapter
from .url_history import URLHistoryAdapter
from .httpx_fingerprint import HttpxFingerprintAdapter
from .httpx_plugin import HttpxFingerprintPlugin
from .httpx_identity import validate_projectdiscovery_httpx
from .runner import AdapterExecutionError, ControlledProcessRunner, ProcessResult
from .katana import KatanaAdapter

__all__ = [
    "AdapterContext",
    "AdapterExecutionError",
    "ControlledProcessRunner",
    "ExternalToolAdapter",
    "ExternalAdapterPlugin",
    "HttpxFingerprintAdapter",
    "HttpxFingerprintPlugin",
    "validate_projectdiscovery_httpx",
    "SubfinderAdapter",
    "URLHistoryAdapter",
    "ProcessResult",
    "KatanaAdapter",
]


#: Which third parties each external tool is documented to contact, and how
#: certain that is. Declared from documentation rather than observed: the
#: subprocess makes calls sh4q never sees, and a tool's real source list
#: changes with its version. Tools that contact only the scan's own target --
#: katana crawls it, httpx fingerprints it -- disclose to no third party and
#: are deliberately absent.
#: adapter -> (services it tells, how certainly we know, detail)
#:
#: The fidelity is per adapter because it is not uniform. Subfinder queries
#: sources sh4q never sees, so only what the tool documents can be claimed.
#: URL history is different: sh4q issues the archive request itself over
#: HTTP, so the contact is observed, not inferred. Reporting it as declared
#: understated what sh4q knows about its own traffic.
ADAPTER_DISCLOSURES: dict[str, tuple[tuple[str, ...], str, str]] = {
    "subfinder": (
        ("subfinder passive sources",),
        "declared",
        "many sources, version-dependent and set by the tool's own config; "
        "sh4q cannot observe which were queried",
    ),
    "url-history": (
        ("web.archive.org",),
        "observed",
        "Wayback CDX API, queried directly by sh4q over HTTP",
    ),
}

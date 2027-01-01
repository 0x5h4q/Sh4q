from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit
import asyncio
import hashlib
import secrets
import httpx
from sh4q.network import RequestLimiter, ScopedHTTPClient, ScopedHTTPError, probe_url
from sh4q.scope import ScopeEngine
from .discovery import Discovery
from .interface import Plugin, PluginMetadata
from pathlib import Path


@dataclass(frozen=True)
class NormalizedPath:
    value: str
    rejected: bool = False
    reason: str | None = None


class DirectoryCandidateError(ValueError):
    """A candidate file cannot be safely admitted for probing."""


@dataclass(frozen=True)
class CandidateLoadResult:
    accepted: tuple[str, ...]
    rejected: tuple[tuple[int, str, str], ...]
    duplicates: int


def load_candidates(path: str | Path, *, max_paths: int = 200, max_length: int = 512) -> CandidateLoadResult:
    """Load and normalize a bounded operator-supplied candidate file."""
    if max_paths < 1 or max_length < 1:
        raise DirectoryCandidateError("directory discovery limits must be positive")
    candidate_path = Path(path).expanduser()
    if not candidate_path.is_file():
        raise DirectoryCandidateError(f"directory candidate file not found: {candidate_path}")
    try:
        lines = candidate_path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise DirectoryCandidateError(
            f"directory candidate file is not valid UTF-8: {candidate_path}"
        ) from error
    accepted: list[str] = []
    rejected: list[tuple[int, str, str]] = []
    seen: set[str] = set()
    duplicates = 0
    for line_number, raw in enumerate(lines, 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            # Wordlists conventionally carry comments. Treating one as a
            # candidate produced a "fragments are not allowed" rejection,
            # which describes the '#' rather than the actual reason.
            continue
        normalized = normalize_candidate(raw, max_length=max_length)
        if normalized.rejected:
            rejected.append((line_number, raw, normalized.reason or "invalid candidate"))
            continue
        if normalized.value in seen:
            duplicates += 1
            continue
        if len(accepted) >= max_paths:
            raise DirectoryCandidateError(
                f"directory candidate file exceeds maximum of {max_paths} paths"
            )
        seen.add(normalized.value)
        accepted.append(normalized.value)
    return CandidateLoadResult(tuple(accepted), tuple(rejected), duplicates)


class DirectoryDiscoveryPlugin(Plugin):
    metadata = PluginMetadata(name="directory-discovery", dependencies=["http"], timeout=900.0, risk_level="active-low", retry_on_timeout=False)

    def __init__(self, scope: ScopeEngine, candidates_file: str | Path, *, max_paths: int = 200, request_budget: int = 200, client_factory=None, limiter: RequestLimiter | None = None, endpoint_scheme: str = "https", endpoint_port: int = 443, proxy: str | None = None):
        if max_paths < 1 or request_budget < 1:
            raise ValueError("directory discovery limits must be positive")
        if endpoint_scheme not in {"http", "https"}:
            raise ValueError("endpoint_scheme must be http or https")
        self._scope = scope
        self._scheme = endpoint_scheme
        self._port = endpoint_port
        self._file = candidates_file
        self._max_paths = max_paths
        self._request_budget = request_budget
        self._client_factory = client_factory or (lambda: ScopedHTTPClient(scope, timeout=15.0, limiter=limiter, proxy=proxy))

    async def execute(self, target: str) -> list[Discovery]:
        loaded = load_candidates(self._file, max_paths=self._max_paths)
        endpoint = probe_url(self._scheme, self._scope.normalize_target(target), self._port, "/")
        discoveries: list[Discovery] = [Discovery(kind="directory_rejected", data={"path": raw, "line": line, "reason": reason}) for line, raw, reason in loaded.rejected]
        swept = 0
        try:
            async with self._client_factory() as client:
                remaining = self._request_budget
                baseline = await self._probe(client, endpoint)
                remaining -= 1
                root_fp = baseline.data.get("fingerprint") if baseline.kind == "directory_observation" else None

                # The root page is the wrong thing to compare a candidate against:
                # every genuine 404 differs from the homepage and would be reported
                # as a candidate. Probe a path that cannot exist to learn what this
                # server's "not found" actually looks like.
                probe_token = secrets.token_hex(16)
                missing = await self._probe(client, endpoint.rstrip("/") + f"/sh4q-{probe_token}")
                remaining -= 1
                missing_fp = missing.data.get("fingerprint") if missing.kind == "directory_observation" else None
                missing_status = missing.data.get("status") if missing.kind == "directory_observation" else None
                discoveries.append(Discovery(kind="directory_baseline", data={
                    "endpoint": endpoint,
                    "fingerprint": root_fp,
                    "not_found_fingerprint": missing_fp,
                    "not_found_status": missing_status,
                }))
                for index, path in enumerate(loaded.accepted):
                    # Every earlier candidate was fully handled, whatever its outcome.
                    swept = index
                    if remaining <= 0:
                        discoveries.append(Discovery(kind="directory_budget_denied", data={"path": path, "reason": "directory request budget exhausted"}))
                        continue
                    url = endpoint.rstrip("/") + path
                    parsed = urlsplit(url)
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    if not parsed.hostname or not self._scope.authorize(parsed.hostname, port).allowed:
                        discoveries.append(Discovery(kind="directory_rejected", data={"path": path, "reason": "out of scope"}))
                        continue
                    result = await self._probe(client, url)
                    remaining -= 1
                    if result.kind == "directory_observation":
                        result.data["path"] = path
                        fingerprint = result.data.get("fingerprint")
                        status = result.data.get("status")
                        # A response is uninteresting when it is byte-identical to
                        # the server's not-found response, when it repeats the root
                        # page (a soft 404), or when it carries the same error
                        # status as the not-found probe.
                        known_missing = (
                            (missing_fp is not None and fingerprint == missing_fp)
                            or (root_fp is not None and fingerprint == root_fp)
                            or (
                                missing_status is not None
                                and status == missing_status
                                and isinstance(status, int)
                                and status >= 400
                            )
                        )
                        result.data["classification"] = (
                            "not_found_match" if known_missing else "candidate_observation"
                        )
                    discoveries.append(result)
                    await asyncio.sleep(1.0)
                swept = len(loaded.accepted)
        except asyncio.CancelledError:
            # The 900s deadline is terminal (retry_on_timeout=False), so
            # letting the cancellation through discarded every observation
            # already made -- each one a request actually sent to the
            # target. The cost was paid; throwing the result away only
            # hides that it was.
            #
            # The truncation record is not optional: a suppressed
            # cancellation never reaches asyncio.wait_for, so without it
            # the scheduler reports a clean completion over a partial sweep.
            total = len(loaded.accepted)
            discoveries.append(Discovery(kind="directory_truncated", data={
                "endpoint": endpoint,
                "total": total,
                "swept": swept,
                "not_swept": total - swept,
                "reason": "stage deadline reached before the sweep finished",
            }))
        return discoveries

    async def _probe(self, client, url: str) -> Discovery:
        try:
            response, body, truncated = await client.get_text_bounded(url, 32768, follow_redirects=False)
            payload = f"{response.status_code}|{response.headers.get('content-type', '')}|{len(body.encode('utf-8'))}|{body}".encode()
            return Discovery(kind="directory_observation", data={"url": url, "status": response.status_code, "location": response.headers.get("location", ""), "content_type": response.headers.get("content-type", ""), "content_length": len(body.encode("utf-8")), "body_truncated": truncated, "fingerprint": hashlib.sha256(payload).hexdigest()})
        except asyncio.CancelledError:
            raise
        except (httpx.HTTPError, ScopedHTTPError, OSError) as error:
            if isinstance(error, ScopedHTTPError) and getattr(error, "phase", None) == "limit":
                return Discovery(kind="directory_budget_denied", data={"url": url, "path": urlsplit(url).path, "reason": str(error)})
            return Discovery(kind="directory_error", data={"url": url, "error": str(error) or type(error).__name__})


def normalize_candidate(raw: str, *, max_length: int = 512) -> NormalizedPath:
    """Normalize one operator-supplied relative path without contacting it."""
    if not isinstance(raw, str):
        return NormalizedPath("", True, "candidate is not text")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        return NormalizedPath("", True, "candidate contains control characters")
    candidate = raw.strip()
    if not candidate:
        return NormalizedPath("", True, "candidate is empty")
    if len(candidate.encode("utf-8")) > max_length:
        return NormalizedPath("", True, "candidate exceeds maximum path length")
    if "#" in candidate:
        return NormalizedPath("", True, "fragments are not allowed")
    if "?" in candidate:
        return NormalizedPath("", True, "query strings are not allowed")
    parsed = urlsplit(candidate)
    if parsed.scheme or parsed.netloc or parsed.username or parsed.password:
        return NormalizedPath("", True, "absolute URLs and credentials are not allowed")
    path = parsed.path
    if not path.startswith("/"):
        path = "/" + path
    segments: list[str] = []
    for segment in path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not segments:
                return NormalizedPath("", True, "path escapes the origin")
            segments.pop()
            continue
        segments.append(segment)
    return NormalizedPath("/" + "/".join(segments))

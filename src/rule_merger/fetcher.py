"""Concurrent HTTP fetcher with retries, jsDelivr fallback, local cache, and secret redaction."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

_RAW_GH_RE = re.compile(
    r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$"
)

USER_AGENT = "unified-proxy-rules/1.0 (+https://github.com/)"


@dataclass(frozen=True)
class SourceSpec:
    """Describes a single remote URL or local file rule source."""

    category: str
    url: str | None = None
    local_path: str | None = None
    format_hint: str = "auto"
    label: str = ""
    is_secret: bool = False
    optional: bool = False
    rule_filter: str = "all"  # "all" | "domain_only" | "ip_only"

    @property
    def safe_label(self) -> str:
        """Human-readable label that NEVER leaks secret URLs."""
        if self.label:
            return self.label
        if self.is_secret:
            return f"[secret:{self.category}]"
        return self.url or self.local_path or "(unknown)"


@dataclass
class FetchResult:
    spec: SourceSpec
    content: str | None = None
    error: str | None = None
    from_cache: bool = False


def _candidate_urls(url: str, is_secret: bool) -> list[str]:
    """Return primary URL plus optional jsDelivr CDN mirrors for public GitHub raw links."""
    urls = [url]
    if is_secret:
        # Never send private/secret URLs to third-party CDNs!
        return urls
    m = _RAW_GH_RE.match(url)
    if m:
        owner, repo, branch, path = m.groups()
        urls.append(f"https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
        urls.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
    return urls


def _fetch_single(
    spec: SourceSpec,
    repo_root: Path,
    cache_dir: Path | None,
    cache_ttl: int,
    timeout: int,
    retries: int,
) -> FetchResult:
    if spec.local_path:
        path = Path(spec.local_path)
        if not path.is_absolute():
            path = repo_root / path
        if not path.exists():
            if spec.optional:
                return FetchResult(spec=spec, content="")
            return FetchResult(spec=spec, error=f"Local file not found: {spec.safe_label}")
        try:
            return FetchResult(spec=spec, content=path.read_text(encoding="utf-8"))
        except OSError as exc:
            return FetchResult(spec=spec, error=f"Failed reading {spec.safe_label}: {exc}")

    if not spec.url:
        return FetchResult(spec=spec, error="Empty source spec")

    # Optional local disk cache (never cache secrets unless explicitly enabled locally)
    cache_file: Path | None = None
    if cache_dir and cache_ttl > 0 and not spec.is_secret:
        digest = hashlib.sha256(spec.url.encode("utf-8")).hexdigest()[:24]
        cache_file = cache_dir / f"{digest}.cache"
        if cache_file.exists():
            age = time.time() - cache_file.stat().st_mtime
            if age <= cache_ttl:
                try:
                    return FetchResult(
                        spec=spec,
                        content=cache_file.read_text(encoding="utf-8"),
                        from_cache=True,
                    )
                except OSError:
                    pass

    candidates = _candidate_urls(spec.url, spec.is_secret)
    last_err = "Unknown error"

    for attempt in range(retries):
        for candidate in candidates:
            req = urllib.request.Request(
                candidate,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "text/plain, application/json, */*",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read()
                    text = raw.decode("utf-8", errors="replace")
                    if cache_file is not None:
                        cache_file.parent.mkdir(parents=True, exist_ok=True)
                        cache_file.write_text(text, encoding="utf-8")
                    return FetchResult(spec=spec, content=text)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                # Redact URL from error string if secret
                err_msg = str(exc)
                if spec.is_secret and spec.url in err_msg:
                    err_msg = err_msg.replace(spec.url, spec.safe_label)
                last_err = err_msg
        if attempt + 1 < retries:
            time.sleep(min(2**attempt, 5))

    return FetchResult(spec=spec, error=f"{spec.safe_label}: {last_err}")


def fetch_all(
    specs: list[SourceSpec],
    repo_root: Path,
    workers: int = 8,
    cache_dir: Path | None = None,
    cache_ttl: int = 0,
    timeout: int = 25,
    retries: int = 3,
) -> list[FetchResult]:
    """Fetch all remote & local sources concurrently while preserving deterministic order.

    Identical remote URLs (matching url & is_secret) or local paths are fetched only once
    per build and reused across categories for speed and snapshot consistency.
    """
    if not specs:
        return []

    unique_groups: dict[tuple[str, str, bool], list[int]] = {}
    unique_specs: list[tuple[tuple[str, str, bool], SourceSpec]] = []

    for idx, spec in enumerate(specs):
        if spec.url:
            key = ("url", spec.url, spec.is_secret)
        elif spec.local_path:
            key = ("local", spec.local_path, spec.optional)
        else:
            key = ("empty", str(idx), False)

        if key not in unique_groups:
            unique_groups[key] = []
            unique_specs.append((key, spec))
        unique_groups[key].append(idx)

    results: list[FetchResult | None] = [None] * len(specs)
    max_workers = max(1, min(workers, len(unique_specs)))

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(
                _fetch_single,
                rep_spec,
                repo_root,
                cache_dir,
                cache_ttl,
                timeout,
                retries,
            ): key
            for key, rep_spec in unique_specs
        }
        for fut in as_completed(future_map):
            key = future_map[fut]
            base_res = fut.result()
            for idx in unique_groups[key]:
                target_spec = specs[idx]
                err = base_res.error
                if err is not None and target_spec.safe_label != base_res.spec.safe_label:
                    err = err.replace(base_res.spec.safe_label, target_spec.safe_label, 1)
                results[idx] = FetchResult(
                    spec=target_spec,
                    content=base_res.content,
                    error=err,
                    from_cache=base_res.from_cache,
                )

    return [r for r in results if r is not None]


def _split_urls(raw: str) -> list[str]:
    """Split newline- or comma-separated URLs from an environment variable."""
    items: list[str] = []
    for chunk in re.split(r"[\r\n,]+", raw.strip()):
        url = chunk.strip()
        if url and not url.startswith("#"):
            items.append(url)
    return items


def load_private_sources(repo_root: Path) -> tuple[list[SourceSpec], dict[str, list[SourceSpec]]]:
    """Load user's private rule URLs from GitHub Secrets (env vars) or `custom/local-secrets.json`.

    Returns:
      (category_sources, force_override_sources)
        - category_sources: merged into normal categories (e.g. direct, proxy, reject, or any custom name)
        - force_override_sources: dict mapping 'direct'|'proxy'|'reject' -> list[SourceSpec]
    """
    normal_specs: list[SourceSpec] = []
    force_specs: dict[str, list[SourceSpec]] = {"direct": [], "proxy": [], "reject": []}

    env_normal_map = {
        "PRIVATE_DIRECT_URLS": "direct",
        "PRIVATE_PROXY_URLS": "proxy",
        "PRIVATE_REJECT_URLS": "reject",
    }
    for env_key, cat in env_normal_map.items():
        val = os.environ.get(env_key, "").strip()
        for idx, url in enumerate(_split_urls(val), start=1):
            normal_specs.append(
                SourceSpec(
                    category=cat,
                    url=url,
                    format_hint="auto",
                    label=f"[secret:{env_key}#{idx}]",
                    is_secret=True,
                )
            )

    env_force_map = {
        "PRIVATE_FORCE_DIRECT_URLS": "direct",
        "PRIVATE_FORCE_PROXY_URLS": "proxy",
        "PRIVATE_FORCE_REJECT_URLS": "reject",
    }
    for env_key, cat in env_force_map.items():
        val = os.environ.get(env_key, "").strip()
        for idx, url in enumerate(_split_urls(val), start=1):
            force_specs[cat].append(
                SourceSpec(
                    category=f"force-{cat}",
                    url=url,
                    format_hint="auto",
                    label=f"[secret:{env_key}#{idx}]",
                    is_secret=True,
                )
            )

    # Advanced JSON mapping via env var PRIVATE_SOURCES_JSON or gitignored custom/local-secrets.json
    json_blobs: list[tuple[str, str]] = []
    env_json = os.environ.get("PRIVATE_SOURCES_JSON", "").strip()
    if env_json:
        json_blobs.append(("PRIVATE_SOURCES_JSON", env_json))

    local_secrets_file = repo_root / "custom" / "local-secrets.json"
    if local_secrets_file.exists():
        json_blobs.append(("local-secrets.json", local_secrets_file.read_text(encoding="utf-8")))

    for origin, blob in json_blobs:
        try:
            parsed = json.loads(blob)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {origin}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"{origin} must be a JSON object mapping category -> URL list")
        for cat, entries in parsed.items():
            if isinstance(entries, str):
                entries = [entries]
            if not isinstance(entries, list):
                continue
            for idx, entry in enumerate(entries, start=1):
                if isinstance(entry, str):
                    url, fmt = entry.strip(), "auto"
                elif isinstance(entry, dict):
                    url = str(entry.get("url", "")).strip()
                    fmt = str(entry.get("format", "auto")).strip()
                else:
                    continue
                if not url:
                    continue
                spec = SourceSpec(
                    category=cat,
                    url=url,
                    format_hint=fmt,
                    label=f"[secret:{origin}:{cat}#{idx}]",
                    is_secret=True,
                )
                if cat in ("force-direct", "force-proxy", "force-reject"):
                    force_specs[cat.removeprefix("force-")].append(spec)
                else:
                    normal_specs.append(spec)

    return normal_specs, force_specs

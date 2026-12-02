"""Core recon logic for bounty-recon-kit. Stdlib only, offline-testable.

Every function that touches the network takes its dependencies as
arguments (resolver, probe base) so tests can run fully offline.
"""

from __future__ import annotations

import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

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

DEFAULT_WORDLIST = Path(__file__).with_name("wordlist.txt")

# Parameter names commonly used to carry a post-login redirect target.
# These are the interesting ones for a bug-bounty hunter: if the app
# reflects one of them without validation, that is an open redirect.
REDIRECT_PARAMS = {
    "next",
    "redirect",
    "redirect_to",
    "redirectto",
    "return",
    "returnurl",
    "return_url",
    "returnto",
    "return_to",
    "callback",
    "url",
    "continue",
    "dest",
    "destination",
    "target",
    "goto",
    "redir",
    "forward",
    "rurl",
}

_LOGIN_HINTS = ("login", "signin", "sign-in", "auth", "account", "sso")

# JS library / framework hints searched for in HTML source.
_JS_HINTS = {
    "jquery": "jQuery",
    "react": "React",
    "angular": "Angular",
    "vue": "Vue.js",
    "_next/": "Next.js",
    "_nuxt/": "Nuxt.js",
    "wp-content": "WordPress",
    "drupal": "Drupal",
    "laravel": "Laravel",
    "django": "Django",
    "rails": "Ruby on Rails",
    "bootstrap": "Bootstrap",
}

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
_GENERATOR_RE_ALT = re.compile(
    r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']',
    re.IGNORECASE,
)
_TAG_RE = re.compile(r"<[^>]+>")


def load_wordlist(path: str | Path | None = None) -> list[str]:
    """Load a wordlist file (one subdomain label per line).

    Blank lines and ``#`` comments are skipped. Falls back to the
    built-in list when ``path`` is None.
    """
    wordlist_path = Path(path) if path else DEFAULT_WORDLIST
    words: list[str] = []
    for line in wordlist_path.read_text(encoding="utf-8").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        words.append(line)
    return words


def is_in_scope(url: str, domain: str) -> bool:
    """True only when ``url`` belongs to ``domain`` or one of its subdomains."""
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return False
    host = host.lower()
    domain = domain.lower().lstrip(".")
    return host == domain or host.endswith("." + domain)


def enumerate_subdomains(
    domain: str,
    words: list[str],
    resolver=None,
) -> list[dict]:
    """Resolve ``<word>.<domain>`` for each word; return the ones that resolve.

    ``resolver`` defaults to :func:`socket.gethostbyname` and is injectable
    so tests can run without DNS.
    """
    resolve = resolver or socket.gethostbyname
    found: list[dict] = []
    for word in words:
        host = f"{word}.{domain}"
        try:
            ip = resolve(host)
        except (socket.gaierror, socket.herror, OSError):
            continue
        found.append({"host": host, "ip": ip})
    return found


def _clean_text(text: str) -> str:
    return re.sub(r"\s+", " ", _TAG_RE.sub("", text)).strip()


def extract_title(html: str) -> str:
    match = _TITLE_RE.search(html)
    return _clean_text(match.group(1)) if match else ""


class _LinkParamParser(HTMLParser):
    """Collects query-param names from links and form actions/inputs."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.params: set[str] = set()

    def _scan_url(self, url: str) -> None:
        absolute = urllib.parse.urljoin(self.base_url, url)
        query = urllib.parse.urlparse(absolute).query
        for name, _ in urllib.parse.parse_qsl(query, keep_blank_values=True):
            self.params.add(name)

    def handle_starttag(self, tag: str, attrs: list) -> None:
        attrs_dict = dict(attrs)
        if tag == "a" and attrs_dict.get("href"):
            self._scan_url(attrs_dict["href"])
        elif tag == "form" and attrs_dict.get("action"):
            self._scan_url(attrs_dict["action"])
        elif tag == "input" and attrs_dict.get("name"):
            self.params.add(attrs_dict["name"])


def find_redirect_params(html: str, base_url: str) -> list[str]:
    """Return sorted redirect-parameter names found in links/forms of ``html``."""
    parser = _LinkParamParser(base_url)
    parser.feed(html)
    found = {name for name in parser.params if name.lower() in REDIRECT_PARAMS}
    return sorted(found, key=str.lower)


def detect_tech(headers: dict, html: str) -> list[str]:
    """Fingerprint tech from response headers and HTML hints."""
    tech: list[str] = []
    server = headers.get("server", "")
    if server:
        tech.append(f"Server: {server}")
    powered_by = headers.get("x-powered-by", "")
    if powered_by:
        tech.append(f"X-Powered-By: {powered_by}")
    generator = _GENERATOR_RE.search(html) or _GENERATOR_RE_ALT.search(html)
    if generator:
        tech.append(f"Generator: {generator.group(1).strip()}")
    lowered = html.lower()
    for needle, label in _JS_HINTS.items():
        # Skip if the label (or something containing it) is already listed,
        # e.g. "Generator: WordPress 6.4" already covers WordPress.
        if any(label in entry for entry in tech):
            continue
        if needle in lowered:
            tech.append(label)
    return tech


class _ChainRecorder(urllib.request.HTTPRedirectHandler):
    """Redirect handler that records every URL in the redirect chain."""

    def __init__(self):
        super().__init__()
        self.chain: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def probe(
    url: str,
    domain: str | None = None,
    timeout: float = 5.0,
    probe_base: str | None = None,
) -> dict:
    """Probe one URL: status, final URL, redirect chain, title, tech, params.

    ``probe_base`` (tests/local labs only) rewrites the scheme+host of
    ``url`` to a local address while keeping the original ``Host`` header,
    so a local fixture can stand in for the real host. Out-of-scope URLs
    are never fetched — :class:`ValueError` is raised instead.
    """
    if domain is not None and not is_in_scope(url, domain):
        raise ValueError(f"out of scope, refusing to probe: {url}")

    fetch_url = url
    headers = {"User-Agent": "bounty-recon-kit/0.1 (+authorized recon only)"}
    if probe_base:
        parsed = urllib.parse.urlparse(url)
        base = urllib.parse.urlparse(probe_base)
        fetch_url = urllib.parse.urlunparse(
            (base.scheme, base.netloc, parsed.path or "/", "", parsed.query, "")
        )
        headers["Host"] = parsed.netloc

    recorder = _ChainRecorder()
    opener = urllib.request.build_opener(recorder)
    request = urllib.request.Request(fetch_url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            final_url = response.geturl()
            raw_headers = {k.lower(): v for k, v in response.headers.items()}
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        final_url = exc.geturl() if hasattr(exc, "geturl") else url
        raw_headers = {k.lower(): v for k, v in exc.headers.items()}
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {
            "url": url,
            "final_url": url,
            "status": None,
            "error": str(exc),
            "redirect_chain": [],
            "title": "",
            "tech": [],
            "redirect_params": [],
            "login_surface": False,
            "score": 0,
        }

    title = extract_title(body)
    tech = detect_tech(raw_headers, body)
    redirect_params = find_redirect_params(body, final_url)
    # A real login surface: a password field, or a login hint in the
    # URL/title. Merely linking to /login does not count.
    lowered_body = body.lower()
    login_surface = (
        'type="password"' in lowered_body
        or "type='password'" in lowered_body
        or any(hint in (final_url + " " + title).lower() for hint in _LOGIN_HINTS)
    )
    result = {
        "url": url,
        "final_url": final_url,
        "status": status,
        "error": None,
        "redirect_chain": recorder.chain,
        "title": title,
        "tech": tech,
        "redirect_params": redirect_params,
        "login_surface": login_surface,
        "score": 0,
    }
    result["score"] = _score(result)
    return result


def _score(result: dict) -> int:
    """Rank live hosts with login surfaces and redirect params first."""
    if result.get("status") is None:
        return 0
    score = 10  # live host
    if result.get("login_surface"):
        score += 5
    score += min(3 * len(result.get("redirect_params", [])), 9)
    if result.get("tech"):
        score += 1
    return score


def rank_results(results: list[dict]) -> list[dict]:
    """Sort by score (desc), then by URL for a stable order."""
    return sorted(results, key=lambda r: (-r.get("score", 0), r["url"]))


def run_pipeline(
    domain: str,
    words: list[str] | None = None,
    delay: float = 0.2,
    timeout: float = 5.0,
    resolver=None,
    probe_base: str | None = None,
) -> dict:
    """Run the full pipeline for one authorized domain.

    Returns ``{"domain": ..., "subdomains": [...], "results": [...]}``
    with results ranked by :func:`rank_results`.
    """
    domain = domain.strip().lower().rstrip(".")
    if not domain or "." not in domain or " " in domain:
        raise ValueError(f"invalid domain: {domain!r}")
    words = words if words is not None else load_wordlist()
    subdomains = enumerate_subdomains(domain, words, resolver=resolver)
    results: list[dict] = []
    for entry in subdomains:
        host = entry["host"]
        for scheme in ("https", "http"):
            candidate = f"{scheme}://{host}/"
            result = probe(
                candidate, domain=domain, timeout=timeout, probe_base=probe_base
            )
            result["host"] = host
            result["ip"] = entry["ip"]
            if result["status"] is not None:
                results.append(result)
                break  # host is live on this scheme; don't probe the other
            if delay:
                time.sleep(delay)
        if delay:
            time.sleep(delay)
    return {
        "domain": domain,
        "subdomains": subdomains,
        "results": rank_results(results),
    }

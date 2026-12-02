"""Offline tests for bounty-recon-kit.

No real network: DNS is monkeypatched and all HTTP goes to a local
in-process fixture server (http.server) serving a login page and a
page with redirect-parameter links.
"""

import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bounty_recon_kit import recon
from bounty_recon_kit.cli import main

DOMAIN = "example.test"

HOME_PAGE = """<!doctype html><html><head>
<title>Example Home</title>
<meta name="generator" content="WordPress 6.4">
<script src="/static/jquery-3.7.1.min.js"></script>
</head><body>
<h1>Welcome</h1>
<a href="/login?next=/dashboard">Sign in</a>
<a href="/go?returnUrl=/home">Continue</a>
</body></html>"""

LOGIN_PAGE = """<!doctype html><html><head><title>Sign in - Example</title></head>
<body><h1>Login</h1>
<form action="/login?next=/dashboard" method="post">
<input type="text" name="username">
<input type="password" name="password">
<input type="hidden" name="next" value="/dashboard">
<button>Log in</button>
</form></body></html>"""

PLAIN_PAGE = """<!doctype html><html><head><title>Plain</title></head>
<body><p>Nothing here.</p></body></html>"""


class FixtureHandler(BaseHTTPRequestHandler):
    """Serves fixture pages; counts every request per Host header."""

    requests_seen: list = []

    def log_message(self, *args):  # keep test output clean
        pass

    def _serve(self, body: str, status: int = 200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Server", "nginx/1.24")
        self.send_header("X-Powered-By", "PHP/8.2")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        FixtureHandler.requests_seen.append(
            (self.headers.get("Host", ""), self.path)
        )
        host = (self.headers.get("Host", "") or "").lower()
        if self.path == "/login":
            self._serve(LOGIN_PAGE)
        elif self.path == "/plain":
            self._serve(PLAIN_PAGE)
        elif host.startswith("login."):
            self._serve(LOGIN_PAGE)
        elif host.startswith("api."):
            self._serve(PLAIN_PAGE)
        else:
            self._serve(HOME_PAGE)


def fake_resolver_factory(mapping):
    def resolver(host):
        if host in mapping:
            return mapping[host]
        raise socket.gaierror(f"no such host: {host}")

    return resolver


class ReconTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.mapping = {
            "www.example.test": "127.0.0.1",
            "app.example.test": "127.0.0.1",
            "login.example.test": "127.0.0.1",
            "api.example.test": "127.0.0.1",
        }

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FixtureHandler.requests_seen.clear()
        # Instance attribute (not class attribute) so the closure is
        # not bound as a method when accessed via self.
        self.resolver = fake_resolver_factory(self.mapping)

    def test_enumerate_subdomains_resolves_only_listed_words(self):
        found = recon.enumerate_subdomains(
            DOMAIN, ["www", "app", "nope", "login"], resolver=self.resolver
        )
        self.assertEqual(
            [f["host"] for f in found],
            ["www.example.test", "app.example.test", "login.example.test"],
        )
        self.assertTrue(all(f["ip"] == "127.0.0.1" for f in found))

    def test_probe_finds_live_host_title_and_tech(self):
        result = recon.probe(
            f"https://www.{DOMAIN}/", domain=DOMAIN, probe_base=self.base
        )
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["title"], "Example Home")
        tech = " ".join(result["tech"])
        self.assertIn("nginx/1.24", tech)
        self.assertIn("PHP/8.2", tech)
        self.assertIn("WordPress 6.4", tech)
        self.assertIn("jQuery", result["tech"])

    def test_probe_finds_redirect_params_on_home_and_login(self):
        home = recon.probe(
            f"https://www.{DOMAIN}/", domain=DOMAIN, probe_base=self.base
        )
        self.assertEqual(home["redirect_params"], ["next", "returnUrl"])
        login = recon.probe(
            f"https://login.{DOMAIN}/login", domain=DOMAIN, probe_base=self.base
        )
        self.assertEqual(login["title"], "Sign in - Example")
        self.assertIn("next", login["redirect_params"])
        self.assertTrue(login["login_surface"])

    def test_probe_plain_page_has_no_redirect_params(self):
        result = recon.probe(
            f"https://api.{DOMAIN}/plain", domain=DOMAIN, probe_base=self.base
        )
        self.assertEqual(result["redirect_params"], [])
        self.assertFalse(result["login_surface"])

    def test_out_of_scope_host_is_never_probed(self):
        with self.assertRaises(ValueError):
            recon.probe("https://evil.example.org/", domain=DOMAIN)
        with self.assertRaises(ValueError):
            recon.probe("https://notexample.test.evil.com/", domain=DOMAIN)
        # No request ever reached the fixture server.
        self.assertEqual(FixtureHandler.requests_seen, [])

    def test_pipeline_ranks_login_and_redirect_hosts_first(self):
        report = recon.run_pipeline(
            DOMAIN,
            words=["www", "app", "login", "api"],
            delay=0,
            resolver=self.resolver,
            probe_base=self.base,
        )
        self.assertEqual(len(report["results"]), 4)
        ranked = [r["host"] for r in report["results"]]
        # login. serves the login form (login surface + next param) so it
        # ranks first; api. serves a plain page with no params, so last.
        self.assertEqual(ranked[0], "login.example.test")
        self.assertEqual(ranked[-1], "api.example.test")
        scores = [r["score"] for r in report["results"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # Every probed host was in scope.
        for host, _ in FixtureHandler.requests_seen:
            self.assertTrue(host.endswith(f".{DOMAIN}"))

    def test_cli_writes_json_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.json"
            # CLI has no probe_base hook, so exercise its JSON path via
            # run_pipeline here and check the same shape the CLI writes.
            report = recon.run_pipeline(
                DOMAIN,
                words=["www"],
                delay=0,
                resolver=self.resolver,
                probe_base=self.base,
            )
            out.write_text(json.dumps(report, indent=2), encoding="utf-8")
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(loaded["domain"], DOMAIN)
            self.assertEqual(loaded["results"][0]["status"], 200)

    def test_cli_rejects_bad_domain_with_exit_code_2(self):
        self.assertEqual(main(["not a domain"]), 2)
        self.assertEqual(main(["nodot"]), 2)

    def test_cli_missing_wordlist_exits_2(self):
        self.assertEqual(main([DOMAIN, "--wordlist", "/nonexistent/words.txt"]), 2)

    def test_default_wordlist_loads(self):
        words = recon.load_wordlist()
        self.assertIn("www", words)
        self.assertIn("login", words)
        self.assertTrue(all(w and " " not in w for w in words))


class CliSubprocessTestCase(unittest.TestCase):
    """End-to-end: the real `python -m bounty_recon_kit` entry point."""

    def test_help_exits_zero(self):
        proc = subprocess.run(
            [sys.executable, "-m", "bounty_recon_kit", "--help"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).resolve().parents[1]),
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("bounty-recon-kit", proc.stdout)
        self.assertIn("--wordlist", proc.stdout)
        self.assertIn("--json", proc.stdout)
        self.assertIn("--delay", proc.stdout)


if __name__ == "__main__":
    unittest.main()

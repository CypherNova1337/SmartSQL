"""UNION detection must not fire on a parameter that never reaches a query."""

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from smartsql.engine import Engine, EngineConfig
from smartsql.models import Technique
from smartsql.scanner import ScanConfig, Scanner
from smartsql.target import Target

PAGE = "<html><body><table><tr><td>Harbor Tent</td><td>297.71</td></tr></table></body></html>"
ERROR = "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version</body></html>"


def _serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


class _Bound(BaseHTTPRequestHandler):
    """A parameterised query: whatever id says, the page is the same."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Union3(BaseHTTPRequestHandler):
    """A string-context injection over a three-column query that shows its rows."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        v = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        body = PAGE
        if "ORDER BY" in v:
            n = int(v.split("ORDER BY")[1].split("-")[0].strip())
            body = PAGE if n <= 3 else ERROR
        elif "UNION SELECT" in v:
            cols = v.split("UNION SELECT")[1].split("--")[0].split(",")
            body = ERROR if len(cols) != 3 else PAGE + "".join(f"<td>{c.strip(chr(39))}</td>" for c in cols)
        elif "'" in v:
            body = ERROR
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def _scan(url):
    with Engine(EngineConfig(timeout=5.0)) as eng:
        report = Scanner(eng, ScanConfig(techniques=[Technique.UNION], detect_waf=False)).scan(Target(url))
    return report.findings


def test_union_ignores_a_parameter_that_reaches_no_query():
    server, base = _serve(_Bound)
    try:
        assert _scan(f"{base}/product?id=4*") == []
    finally:
        server.shutdown()


def test_union_still_finds_a_real_injection_and_its_output_column():
    server, base = _serve(_Union3)
    try:
        findings = _scan(f"{base}/search?q=tent*")
        assert len(findings) == 1
        assert findings[0].columns == 3
        assert "output shown in column 1" in findings[0].notes
    finally:
        server.shutdown()


class _OrderBy(BaseHTTPRequestHandler):
    """sort goes straight into ORDER BY; errors show as a bare 500."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        v = parse_qs(urlparse(self.path).query).get("sort", [""])[0]
        ok = v in ("price", "name")
        if v.startswith("price,(SELECT (CASE WHEN ("):
            cond = v.split("WHEN (")[1].split(")")[0]
            ok = cond.replace(" ", "") in ("1=1",)
        body, code = (PAGE, 200) if ok else ("<html><body>Something went wrong.</body></html>", 500)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_order_by_injection_is_found():
    server, base = _serve(_OrderBy)
    try:
        with Engine(EngineConfig(timeout=5.0)) as eng:
            report = Scanner(eng, ScanConfig(techniques=[Technique.BOOLEAN], detect_waf=False)).scan(Target(f"{base}/list?sort=price*"))
        assert len(report.findings) == 1
        assert report.findings[0].template
    finally:
        server.shutdown()


def test_order_by_check_ignores_a_bound_parameter():
    server, base = _serve(_Bound)
    try:
        with Engine(EngineConfig(timeout=5.0)) as eng:
            report = Scanner(eng, ScanConfig(techniques=[Technique.BOOLEAN], detect_waf=False)).scan(Target(f"{base}/list?sort=price*"))
        assert report.findings == []
    finally:
        server.shutdown()


class _Like(BaseHTTPRequestHandler):
    """q goes into name LIKE '%q%'; errors show as a bare 500."""

    ROWS = ["Ridge Tent", "Ridge Lamp", "Harbor Tent"]

    def log_message(self, *a):
        pass

    def do_GET(self):
        import re

        v = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        sql = f"'%{v}%'"
        body, code = "<html><body>Something went wrong.</body></html>", 500
        m = re.fullmatch(r"'%([A-Za-z ]*)%'(?: AND (1=[12]) AND '%'='%')?", sql)
        if m:
            rows = [r for r in self.ROWS if m.group(1).lower() in r.lower()]
            if m.group(2) == "1=2":
                rows = []
            body, code = "<html><body>" + "".join(f"<p>{r}</p>" for r in rows) + "</body></html>", 200
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def test_like_context_is_found():
    server, base = _serve(_Like)
    try:
        with Engine(EngineConfig(timeout=5.0)) as eng:
            report = Scanner(eng, ScanConfig(techniques=[Technique.BOOLEAN], detect_waf=False)).scan(Target(f"{base}/search?q=Ridge*"))
        assert len(report.findings) == 1
        assert report.findings[0].prefix == "%'"
    finally:
        server.shutdown()


def test_like_wildcards_are_sent_encoded_and_tamper_escapes_are_not():
    t = Target("http://example.test/search?q=Ridge*&page=1")
    point = t.injection_points()[0]
    url = t.build(point, "%' AND 1=1 AND '%'='").url
    assert "Ridge%25'" in url and "'%25'" in url
    assert parse_qs(urlparse(url).query)["q"] == ["Ridge%' AND 1=1 AND '%'='"]
    assert "%41ND" in t.build(point, "' %41ND 1=1").url

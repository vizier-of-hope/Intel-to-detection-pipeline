import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from i2d import corroborate
from i2d.corroborate import ThreatFox, VirusTotal
from i2d.models import Indicator


@pytest.fixture
def service(monkeypatch):
    """A local HTTP service answering with the documented response formats."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    requests, answers = [], {}

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            requests.append((self.path, dict(self.headers), json.loads(body) if body else None))
            status, answer = answers.get(self.path, (404, {}))
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(answer).encode())

        do_GET = do_POST = _reply

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(ThreatFox, "url", f"{base}/tf")
    monkeypatch.setattr(VirusTotal, "url", base)
    yield requests, answers
    server.shutdown()


def test_threatfox(service):
    requests, answers = service
    row = {"malware_printable": "Azure30", "confidence_level": 75, "reference": "https://other.example.org/x"}
    answers["/tf"] = (200, {"query_status": "ok", "data": [row]})
    (sighting,) = ThreatFox("key").lookup(Indicator("domain", "evil-host.com"))
    assert sighting.malicious and sighting.reference == row["reference"]
    path, headers, body = requests[0]
    assert headers["Auth-Key"] == "key"
    assert body == {"query": "search_ioc", "search_term": "evil-host.com", "exact_match": True}
    answers["/tf"] = (200, {"query_status": "no_result", "data": "Your search did not yield any results"})
    assert ThreatFox("key").lookup(Indicator("sha256", "ab" * 32)) == []
    assert requests[1][2]["query"] == "search_hash"


@pytest.mark.parametrize(("engines", "expected"), [(12, 1), (2, 0)])
def test_virustotal_needs_several_engines(service, engines, expected):
    _, answers = service
    stats = {"malicious": engines, "harmless": 50, "undetected": 8}
    answers["/domains/evil-host.com"] = (200, {"data": {"attributes": {"last_analysis_stats": stats}}})
    assert len(VirusTotal("key").lookup(Indicator("domain", "evil-host.com"))) == expected


def test_unknown_to_virustotal_is_not_an_error_but_an_outage_is(service):
    _, answers = service
    assert VirusTotal("key").lookup(Indicator("ipv4", "96.62.217.74")) == []
    answers["/ip_addresses/96.62.217.74"] = (429, {})
    with pytest.raises(OSError):
        VirusTotal("key").lookup(Indicator("ipv4", "96.62.217.74"))


def test_restricted_reports_are_never_looked_up_online(make_report, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "key")
    assert corroborate.online_sources(make_report("x", tlp="GREEN"), "GREEN")
    for tlp in ("AMBER", "RED"):
        with pytest.raises(PermissionError):
            corroborate.online_sources(make_report("x", tlp=tlp), "GREEN")

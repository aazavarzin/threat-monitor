"""Тесты устойчивости источников: битые логи, кэш, 429, таймаут."""
import json

import requests

from collectors import SuricataCollector, VirusTotalCollector, VulnersCollector, http_json


class FakeResponse:
    def __init__(self, status_code, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload or {}
        self.headers = headers or {}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeSession:
    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def request(self, method, url, **kwargs):
        item = self.script[min(self.calls, len(self.script) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item


def vt_payload(malicious=5):
    return {"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": 1, "harmless": 60, "undetected": 10},
        "reputation": -5, "country": "RU", "as_owner": "Demo ISP"}}}


def test_missing_log_file_is_graceful(tmp_path):
    events, status = SuricataCollector(tmp_path / "nope.json").load()
    assert events == []
    assert status.status == "unavailable"


def test_corrupted_lines_are_skipped(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text('{"event_type": "dns", "src_ip": "10.0.0.1"}\n'
                    '{ this is not json }\n'
                    '{"event_type": "alert", "src_ip": "1.2.3.4"}\n', encoding="utf-8")
    events, status = SuricataCollector(path).load()
    assert len(events) == 2
    assert status.status == "degraded"


def test_virustotal_demo_cache(tmp_path):
    (tmp_path / "virustotal_ip_1_2_3_4.json").write_text(json.dumps(vt_payload(7)), encoding="utf-8")
    collector = VirusTotalCollector(api_key="", cache_dir=tmp_path, mode="demo")
    result = collector.check_ip("1.2.3.4")
    assert result["malicious"] == 7 and result["origin"] == "cache"
    assert collector.status.status == "demo"


def test_virustotal_missing_cache_degrades(tmp_path):
    collector = VirusTotalCollector(api_key="", cache_dir=tmp_path, mode="demo")
    assert collector.check_ip("9.9.9.9") is None
    assert collector.status.status == "degraded"


def test_http_429_is_retried():
    session = FakeSession([FakeResponse(429, headers={"Retry-After": "0"}),
                           FakeResponse(200, vt_payload(3))])
    payload, error = http_json(session, "GET", "https://example.test", backoff=0, max_retries=3)
    assert error is None and payload["data"]["attributes"]["last_analysis_stats"]["malicious"] == 3
    assert session.calls == 2


def test_timeout_does_not_raise():
    session = FakeSession([requests.exceptions.Timeout()])
    payload, error = http_json(session, "GET", "https://example.test", backoff=0, max_retries=2)
    assert payload is None and "таймаут" in error


def test_live_api_success_and_cache_write(tmp_path):
    session = FakeSession([FakeResponse(200, vt_payload(9))])
    collector = VirusTotalCollector(api_key="demo-key", cache_dir=tmp_path, mode="live",
                                    min_interval=0, backoff=0, session=session)
    result = collector.check_ip("1.2.3.4")
    assert result["malicious"] == 9 and result["origin"] == "api"
    assert (tmp_path / "virustotal_ip_1_2_3_4.json").is_file()


def test_vulners_corrupted_cache_returns_empty(tmp_path):
    (tmp_path / "vulners_apache.json").write_text("{ broken", encoding="utf-8")
    collector = VulnersCollector(api_key="", cache_dir=tmp_path, mode="demo")
    assert collector.search("Apache") == []
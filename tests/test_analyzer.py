"""Тесты анализа: формулы риска, уровни, корреляция, выделение ПО."""
import pytest

from analyzer import (aggregate_ip_activity, build_threats, classify_risk, detect_dns_flood,
                      extract_software, filter_cves, normalize_events, parse_networks,
                      score_ip_threat, score_vulnerability)
from config import load_config

PARAMS = load_config().get("analysis")
NETS = parse_networks(PARAMS["home_net"])


def dns_events(count, src="10.0.0.12"):
    return [{"timestamp": "2026-12-17T10:00:00.000000+0000", "event_type": "dns",
             "src_ip": src, "dest_ip": "8.8.8.8", "dns": {"rrname": f"q{i}.bad.top"}}
            for i in range(count)]


def test_normalize_events_keeps_fields():
    df = normalize_events(dns_events(3))
    assert len(df) == 3
    assert df.iloc[0]["dns_query"] == "q0.bad.top"
    assert df.iloc[0]["event_type"] == "dns"


def test_dns_flood_detection():
    activity = aggregate_ip_activity(normalize_events(dns_events(30)), NETS)
    assert activity["10.0.0.12"]["dns_events"] == 30
    assert detect_dns_flood(activity, PARAMS["dns_flood_threshold"]) == ["10.0.0.12"]
    assert detect_dns_flood(aggregate_ip_activity(normalize_events(dns_events(5)), NETS), 25) == []


def test_score_ip_threat_formula():
    act = {"events": 150, "dns_events": 0, "severities": [1]}
    vt = {"malicious": 10, "suspicious": 0}
    score, factors = score_ip_threat(act, vt, PARAMS, targets_critical=False)
    # 0.4*100 + 0.25*100 + 0.2*100 + 0.15*0 = 85
    assert score == 85.0
    assert factors["base_score"] == 85.0
    assert classify_risk(score, PARAMS["risk_levels"]) == "critical"


def test_correlation_bonus_for_critical_asset():
    act = {"events": 150, "dns_events": 0, "severities": [1]}
    vt = {"malicious": 10, "suspicious": 0}
    without, _ = score_ip_threat(act, vt, PARAMS, targets_critical=False)
    with_bonus, factors = score_ip_threat(act, vt, PARAMS, targets_critical=True)
    assert with_bonus == min(100.0, without + PARAMS["bonus"]["critical_asset"])
    assert "critical_asset" in factors["bonuses"]


@pytest.mark.parametrize("score,level", [(100, "critical"), (85, "critical"), (84.9, "high"),
                                         (65, "high"), (64.9, "medium"), (40, "medium"),
                                         (39.9, "low"), (0, "low")])
def test_risk_level_boundaries(score, level):
    assert classify_risk(score, PARAMS["risk_levels"]) == level


def test_score_vulnerability_formula():
    assert score_vulnerability(10.0, 3, 50, PARAMS, False)[0] == 100.0
    # 0.6*70 + 0 + 0 = 42
    assert score_vulnerability(7.0, 0, 0, PARAMS, False)[0] == 42.0
    # бонус за контакт с вредоносным IP
    assert score_vulnerability(7.0, 0, 0, PARAMS, True)[0] == 57.0


def test_filter_cves_threshold():
    cves = [{"id": "A", "cvss": 9.8}, {"id": "B", "cvss": 6.5}, {"id": "C", "cvss": 7.0}]
    result = filter_cves(cves, 7.0)
    assert [c["id"] for c in result] == ["A", "C"]


def test_extract_software_from_signature_and_user_agent():
    events = [
        {"event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "10.0.0.5",
         "alert": {"signature": "ET EXPLOIT Apache HTTP Server 2.4.49 Path Traversal", "severity": 1}},
        {"event_type": "http", "src_ip": "10.0.0.12", "dest_ip": "5.6.7.8",
         "http": {"http_user_agent": "curl/7.79.1"}},
    ]
    software = extract_software(normalize_events(events), NETS)
    assert software["Apache"]["assets"] == ["10.0.0.5"]
    assert software["Apache"]["versions"] == ["2.4.49"]
    assert software["curl"]["assets"] == ["10.0.0.12"]


def test_allowlist_and_internal_hosts_are_skipped():
    events = dns_events(5, src="10.0.0.5") + [
        {"event_type": "dns", "src_ip": "10.0.0.99", "dest_ip": "8.8.8.8", "dns": {"rrname": "x"}}]
    threats, _, _ = build_threats(normalize_events(events), {}, {}, PARAMS)
    assert threats == []      # 8.8.8.8 в allowlist, внутренние хосты ниже порога DNS
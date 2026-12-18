"""Генератор автономного демо-набора: логи Suricata и кэш ответов VirusTotal/Vulners.

Данные синтетические: реальные вредоносные файлы и трафик не используются.
"""
from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from collectors import safe_filename, write_json_file
from config import BASE_DIR

logger = logging.getLogger(__name__)

VT_STATS = {
    "185.220.101.45": dict(malicious=14, suspicious=3, harmless=58, undetected=15,
                           reputation=-50, country="RU", as_owner="Tor Exit Node"),
    "45.155.205.233": dict(malicious=11, suspicious=2, harmless=62, undetected=15,
                           reputation=-30, country="NL", as_owner="Scanner Hosting"),
    "103.94.157.12": dict(malicious=6, suspicious=1, harmless=65, undetected=18,
                          reputation=-10, country="CN", as_owner="VPS Provider"),
    "91.219.236.18": dict(malicious=17, suspicious=4, harmless=52, undetected=17,
                          reputation=-80, country="RU", as_owner="Bulletproof Hosting"),
    "203.0.113.77": dict(malicious=2, suspicious=1, harmless=70, undetected=17,
                         reputation=0, country="US", as_owner="Research Scanner"),
    "8.8.8.8": dict(malicious=0, suspicious=0, harmless=85, undetected=5,
                    reputation=100, country="US", as_owner="Google LLC"),
}

VULN_DB = {
    "apache": [
        ("CVE-2021-41773", "Apache HTTP Server 2.4.49 Path Traversal", 9.8, "2021-10-05"),
        ("CVE-2021-42013", "Apache HTTP Server 2.4.50 Path Traversal / RCE", 9.8, "2021-10-07"),
        ("CVE-2021-40438", "Apache mod_proxy SSRF", 9.0, "2021-09-16"),
        ("CVE-2021-33193", "Apache HTTP/2 crafted method validation bypass", 7.5, "2021-08-16"),
    ],
    "log4j": [
        ("CVE-2021-44228", "Log4Shell: Apache Log4j2 JNDI RCE", 10.0, "2021-12-10"),
        ("CVE-2021-45046", "Apache Log4j2 Thread Context Lookup RCE", 9.0, "2021-12-14"),
        ("CVE-2021-45105", "Apache Log4j2 infinite recursion DoS", 5.9, "2021-12-18"),
        ("CVE-2021-44832", "Apache Log4j2 JDBC Appender RCE", 6.6, "2021-12-28"),
    ],
    "openssh": [
        ("CVE-2024-6387", "OpenSSH regreSSHion signal handler RCE", 8.1, "2024-07-01"),
        ("CVE-2023-48795", "OpenSSH Terrapin prefix truncation attack", 5.9, "2023-12-18"),
        ("CVE-2023-51385", "OpenSSH ProxyCommand command injection", 6.5, "2023-12-18"),
    ],
    "nginx": [
        ("CVE-2021-23017", "nginx resolver off-by-one heap write", 7.7, "2021-05-25"),
        ("CVE-2019-9511", "HTTP/2 Data Dribble DoS", 7.5, "2019-08-13"),
        ("CVE-2019-9513", "HTTP/2 Resource Loop DoS", 7.5, "2019-08-13"),
    ],
    "curl": [
        ("CVE-2023-38545", "curl SOCKS5 heap buffer overflow", 9.8, "2023-10-11"),
        ("CVE-2023-38039", "curl HTTP headers resource exhaustion", 7.5, "2023-09-13"),
    ],
}


def _ts(base: datetime, offset: int) -> str:
    return (base + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000"


def alert_event(base, offset, src, dst, dport, signature, severity, sid, app="http"):
    return {
        "timestamp": _ts(base, offset), "event_type": "alert", "host": "suricata-demo",
        "src_ip": src, "src_port": 40000 + offset % 20000, "dest_ip": dst, "dest_port": dport,
        "proto": "TCP", "app_proto": app,
        "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1,
                  "signature": signature, "category": "Attempted Administrator Privilege Gain",
                  "severity": severity},
        "flow": {"pkts_toserver": 4, "pkts_toclient": 3, "bytes_toserver": 720,
                 "bytes_toclient": 540, "start": _ts(base, offset)},
    }


def dns_event(base, offset, src, resolver, query, tx_id):
    return {
        "timestamp": _ts(base, offset), "event_type": "dns", "host": "suricata-demo",
        "src_ip": src, "src_port": 50000 + tx_id % 10000, "dest_ip": resolver, "dest_port": 53,
        "proto": "UDP", "dns": {"type": "query", "id": tx_id % 65535, "rrname": query,
                                "rrtype": "A", "tx_id": tx_id % 1024},
    }


def flow_event(base, offset, src, dst, dport, app_proto="tls", http=False, user_agent="", hostname=""):
    event = {
        "timestamp": _ts(base, offset), "event_type": "http" if http else "flow",
        "host": "suricata-demo", "src_ip": src, "src_port": 45000 + offset % 10000,
        "dest_ip": dst, "dest_port": dport, "proto": "TCP", "app_proto": app_proto,
        "flow": {"pkts_toserver": 12, "pkts_toclient": 14, "bytes_toserver": 2400,
                 "bytes_toclient": 8600, "start": _ts(base, offset), "state": "established"},
    }
    if http:
        event["http"] = {"hostname": hostname, "url": "/api/v1/beacon", "http_user_agent": user_agent,
                         "http_method": "POST", "http_content_type": "application/octet-stream",
                         "status": 200, "length": 512}
    return event


def build_events() -> List[dict]:
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=3)
    events: List[dict] = []
    clock = 0

    # A. Эксплуатация Apache на 10.0.0.5 (160 событий)
    for _ in range(120):
        events.append(alert_event(base, clock, "185.220.101.45", "10.0.0.5", 80,
                                  "ET EXPLOIT Apache HTTP Server 2.4.49 Path Traversal (CVE-2021-41773)",
                                  1, 2002141))
        clock += 2
    for _ in range(40):
        events.append(alert_event(base, clock, "185.220.101.45", "10.0.0.5", 80,
                                  "ET WEB_SERVER Apache 2.4.49 Traversal Attempt", 2, 2002142))
        clock += 3

    # B. Log4Shell против 10.0.0.7 (75 событий)
    for _ in range(75):
        events.append(alert_event(base, clock, "45.155.205.233", "10.0.0.7", 8080,
                                  "ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228)", 1, 2034907))
        clock += 4

    # C. Брутфорс SSH на 10.0.0.9 (90 событий)
    for _ in range(90):
        events.append(alert_event(base, clock, "103.94.157.12", "10.0.0.9", 22,
                                  "ET SCAN Potential SSH Brute Force Attack", 2, 2001219, app="ssh"))
        clock += 2

    # D. C2-канал: 10.0.0.12 -> 91.219.236.18 (100 flow + 15 http + 5 alert)
    for _ in range(100):
        events.append(flow_event(base, clock, "10.0.0.12", "91.219.236.18", 443))
        clock += 5
    for _ in range(15):
        events.append(flow_event(base, clock, "10.0.0.12", "91.219.236.18", 443, app_proto="http",
                                 http=True, user_agent="curl/7.79.1", hostname="cdn-update.top"))
        clock += 7
    for _ in range(5):
        events.append(alert_event(base, clock, "10.0.0.12", "91.219.236.18", 443,
                                  "ET MALWARE Cobalt Strike Beacon Activity", 1, 2027865, app="tls"))
        clock += 11

    # E. Сканирование nginx на 10.0.0.20 (12 событий, низкий риск)
    for _ in range(12):
        events.append(alert_event(base, clock, "203.0.113.77", "10.0.0.20", 80,
                                  "ET SCAN nginx Resolver Probe (CVE-2021-23017)", 3, 2033001))
        clock += 9

    # F. DNS-флуд/DGA с рабочего места 10.0.0.12 (210 запросов)
    for i in range(180):
        events.append(dns_event(base, clock, "10.0.0.12", "8.8.8.8",
                                f"{i:04x}{'abcd'[i % 4]}.cdn-update.top", i))
        clock += 1
    legit = ["www.google.com", "api.github.com", "update.microsoft.com",
             "pypi.org", "cdn.jsdelivr.net", "docs.python.org"]
    for i in range(30):
        events.append(dns_event(base, clock, "10.0.0.12", "8.8.8.8", legit[i % len(legit)], 1000 + i))
        clock += 2
    for i in range(5):   # обычный хост — ниже порога, угрозой не станет
        events.append(dns_event(base, clock, "10.0.0.5", "8.8.8.8", "repo.apache.org", 2000 + i))
        clock += 30

    return events


def build_vt_cache() -> Dict[str, dict]:
    payloads = {}
    for ip, stats in VT_STATS.items():
        payloads[ip] = {"data": {"id": ip, "type": "ip_address", "attributes": {
            "last_analysis_stats": {k: stats[k] for k in ("malicious", "suspicious", "harmless", "undetected")},
            "reputation": stats["reputation"], "country": stats["country"],
            "as_owner": stats["as_owner"], "tags": ["demo"],
            "last_analysis_date": 1766000000,
        }}}
    return payloads


def build_vulners_payload(rows) -> dict:
    search = [{"_id": cve_id, "_source": {
        "id": cve_id, "title": title, "type": "cve",
        "cvss": {"score": score, "vector": "AV:N/AC:L/PR:N/UI:N"},
        "published": f"{published}T00:00:00", "href": f"https://vulners.com/cve/{cve_id}",
    }} for cve_id, title, score, published in rows]
    return {"result": "OK", "data": {"search": search, "total": len(search)}}


def ensure_demo_data(logs_path: Path, cache_dir: Path, force: bool = False) -> List[str]:
    """Создаёт недостающие демо-файлы. Возвращает список созданных путей."""
    logs_path, cache_dir = Path(logs_path), Path(cache_dir)
    created: List[str] = []

    if force or not logs_path.is_file():
        events = build_events()
        logs_path.parent.mkdir(parents=True, exist_ok=True)
        with logs_path.open("w", encoding="utf-8") as fh:
            for event in events:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        created.append(str(logs_path))
        logger.info("Создан демо-лог Suricata: %s (%d событий)", logs_path, len(events))

    for ip, payload in build_vt_cache().items():
        path = cache_dir / f"virustotal_ip_{safe_filename(ip)}.json"
        if force or not path.is_file():
            write_json_file(path, payload)
            created.append(str(path))

    for product, rows in VULN_DB.items():
        path = cache_dir / f"vulners_{safe_filename(product)}.json"
        if force or not path.is_file():
            write_json_file(path, build_vulners_payload(rows))
            created.append(str(path))

    return created


def main() -> int:
    parser = argparse.ArgumentParser(description="Генератор демо-данных (логи Suricata + кэш API)")
    parser.add_argument("--force", action="store_true", help="пересоздать файлы, даже если они есть")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
    created = ensure_demo_data(BASE_DIR / "data" / "eve.json", BASE_DIR / "data" / "cache", args.force)
    print(f"Создано файлов: {len(created)}")
    for path in created:
        print("  ", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""Анализ: агрегация событий, корреляция источников, расчёт risk score и уровня риска."""
from __future__ import annotations

import ipaddress
import logging
import re
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import pandas as pd

logger = logging.getLogger(__name__)

EVENT_COLUMNS = ["timestamp", "event_type", "src_ip", "dest_ip", "dest_port", "proto",
                 "app_proto", "signature", "severity", "dns_query", "user_agent"]

# В Suricata alert.severity — приоритет: 1 — самый высокий.
SEVERITY_SCORE = {1: 100.0, 2: 60.0, 3: 30.0}
RISK_LEVELS_ORDER = ["low", "medium", "high", "critical"]
RISK_LEVELS_RU = {"low": "низкий", "medium": "средний", "high": "высокий", "critical": "критический"}

SOFTWARE_PATTERNS = [
    ("Log4j", re.compile(r"log4j", re.I), re.compile(r"log4j[ /-]?(\d+(?:\.\d+)+)", re.I)),
    ("Apache", re.compile(r"\bapache\b", re.I),
     re.compile(r"apache(?:\s+http\s+server)?[ /](\d+(?:\.\d+)+)", re.I)),
    ("OpenSSH", re.compile(r"openssh|\bssh\b", re.I), re.compile(r"openssh[ _/](\d+(?:\.\d+)+)", re.I)),
    ("nginx", re.compile(r"\bnginx\b", re.I), re.compile(r"nginx[ /](\d+(?:\.\d+)+)", re.I)),
    ("curl", re.compile(r"\bcurl\b", re.I), re.compile(r"curl[ /](\d+(?:\.\d+)+)", re.I)),
]


# --------------------------------------------------------------------------- утилиты
def parse_networks(cidrs: Iterable[str]) -> list:
    nets = []
    for item in cidrs or []:
        try:
            nets.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            logger.warning("Некорректная подсеть в настройках: %s", item)
    return nets


def is_valid_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def is_internal(ip: Any, networks: Optional[list] = None) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    if any(addr in net for net in (networks or [])):
        return True
    return addr.is_private or addr.is_loopback


def normalize_events(raw_events: List[dict]) -> pd.DataFrame:
    """Сырые события eve.json -> плоская таблица pandas."""
    rows = []
    for ev in raw_events or []:
        if not isinstance(ev, dict):
            continue
        alert = ev.get("alert") if isinstance(ev.get("alert"), dict) else {}
        dns = ev.get("dns") if isinstance(ev.get("dns"), dict) else {}
        http = ev.get("http") if isinstance(ev.get("http"), dict) else {}
        rows.append({
            "timestamp": ev.get("timestamp", ""),
            "event_type": ev.get("event_type", "unknown"),
            "src_ip": ev.get("src_ip", ""),
            "dest_ip": ev.get("dest_ip", ""),
            "dest_port": ev.get("dest_port"),
            "proto": ev.get("proto", ""),
            "app_proto": ev.get("app_proto", ""),
            "signature": alert.get("signature", ""),
            "severity": alert.get("severity"),
            "dns_query": dns.get("rrname") or dns.get("query") or "",
            "user_agent": http.get("http_user_agent", ""),
        })
    df = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    if df.empty:
        return df
    df["severity"] = pd.to_numeric(df["severity"], errors="coerce")
    for column in EVENT_COLUMNS:
        if column not in ("severity", "dest_port"):
            df[column] = df[column].fillna("").astype(str)
    return df


# --------------------------------------------------------------------------- агрегация
def aggregate_ip_activity(df: pd.DataFrame, networks: Optional[list] = None) -> Dict[str, Dict[str, Any]]:
    """Событийная активность по IP.

    Правила атрибуции:
      * src_ip учитывается всегда;
      * dest_ip учитывается только для внешних адресов при исходящем соединении
        из внутренней сети (C2, обращения к подозрительным серверам);
      * жертвы внутренних атак не становятся «угрозами».
    """
    networks = networks or []
    activity: Dict[str, Dict[str, Any]] = {}

    def touch(ip: str) -> Dict[str, Any]:
        if ip not in activity:
            activity[ip] = {
                "ip": ip, "internal": is_internal(ip, networks), "events": 0, "alerts": 0,
                "dns_events": 0, "dns_queries": set(), "severities": [], "signatures": Counter(),
                "targets": set(), "first_seen": "", "last_seen": "",
            }
        return activity[ip]

    def mark(entry: Dict[str, Any], row, kind: str, counterpart: str) -> None:
        entry["events"] += 1
        if kind == "alert":
            entry["alerts"] += 1
            if row.signature:
                entry["signatures"][row.signature] += 1
            if row.severity is not None and not pd.isna(row.severity):
                entry["severities"].append(int(row.severity))
        elif kind == "dns":
            entry["dns_events"] += 1
            if row.dns_query:
                entry["dns_queries"].add(row.dns_query)
        if is_valid_ip(counterpart):
            entry["targets"].add(counterpart)
        ts = row.timestamp or ""
        if ts:
            if not entry["first_seen"] or ts < entry["first_seen"]:
                entry["first_seen"] = ts
            if not entry["last_seen"] or ts > entry["last_seen"]:
                entry["last_seen"] = ts

    if df is None or df.empty:
        return activity

    for row in df.itertuples(index=False):
        kind = row.event_type
        src, dst = row.src_ip, row.dest_ip
        if is_valid_ip(src):
            mark(touch(src), row, kind, dst)
        if kind != "dns" and is_valid_ip(dst) and not is_internal(dst, networks) and is_internal(src, networks):
            mark(touch(dst), row, kind, src)

    for entry in activity.values():
        queries = sorted(entry["dns_queries"])
        entry["unique_dns_queries"] = len(queries)
        entry["dns_queries_sample"] = queries[:5]
        entry["dns_queries"] = queries
        entry["top_signatures"] = [{"signature": s, "count": c}
                                   for s, c in entry["signatures"].most_common(3)]
        entry["targets"] = sorted(entry["targets"])
        entry["max_severity"] = min(entry["severities"]) if entry["severities"] else None
        entry.pop("signatures", None)
    return activity


def detect_dns_flood(activity: Dict[str, Dict[str, Any]], threshold: int) -> List[str]:
    return [ip for ip, a in activity.items() if a.get("dns_events", 0) >= threshold]


def extract_software(df: pd.DataFrame, networks: Optional[list] = None) -> Dict[str, Dict[str, Any]]:
    """ПО/сервисы из сигнатур Suricata (актив-жертва) и User-Agent (актив-источник)."""
    networks = networks or []
    inventory: Dict[str, Dict[str, Any]] = {}
    if df is None or df.empty:
        return inventory

    def add(product: str, version: str, asset: str, evidence: str) -> None:
        info = inventory.setdefault(product, {"product": product, "versions": set(),
                                              "assets": set(), "events": 0, "evidence": set()})
        info["events"] += 1
        if version:
            info["versions"].add(version)
        if is_valid_ip(asset):
            info["assets"].add(asset)
        if evidence:
            info["evidence"].add(evidence[:120])

    for row in df.itertuples(index=False):
        alert_asset = row.dest_ip if is_internal(row.dest_ip, networks) else row.src_ip
        for text, asset in ((row.signature, alert_asset), (row.user_agent, row.src_ip)):
            if not text:
                continue
            for product, pattern, version_re in SOFTWARE_PATTERNS:
                if pattern.search(text):
                    match = version_re.search(text)
                    add(product, match.group(1) if match else "", asset, text)
                    break

    for info in inventory.values():
        info["versions"] = sorted(info["versions"])
        info["assets"] = sorted(info["assets"])
        info["evidence"] = sorted(info["evidence"])[:3]
    return inventory


# --------------------------------------------------------------------------- оценка риска
def filter_cves(cves: List[dict], threshold: float) -> List[dict]:
    out = []
    for cve in cves or []:
        try:
            score = float(cve.get("cvss", 0) or 0)
        except (TypeError, ValueError):
            score = 0.0
        if score >= float(threshold):
            out.append({**cve, "cvss": score})
    return sorted(out, key=lambda c: c["cvss"], reverse=True)


def classify_risk(score: float, levels: Optional[dict] = None) -> str:
    levels = levels or {}
    if score >= float(levels.get("critical", 85)):
        return "critical"
    if score >= float(levels.get("high", 65)):
        return "high"
    if score >= float(levels.get("medium", 40)):
        return "medium"
    return "low"


def score_ip_threat(act: Dict[str, Any], vt: Optional[dict], params: dict,
                    targets_critical: bool = False) -> Tuple[float, dict]:
    """Risk score для IP: 4 фактора + 2 корреляционных бонуса (шкала 0..100)."""
    sat = params.get("saturation", {})
    weights = params.get("weights_ip", {})
    bonus_cfg = params.get("bonus", {})

    malicious = int((vt or {}).get("malicious", 0) or 0)
    suspicious = int((vt or {}).get("suspicious", 0) or 0)
    events = int(act.get("events", 0))
    dns_events = int(act.get("dns_events", 0))
    severities = act.get("severities") or []
    severity = min(severities) if severities else None

    vt_factor = min((malicious + 0.5 * suspicious) / float(sat.get("vt_detections", 10)), 1.0) * 100
    activity_factor = min(events / float(sat.get("events", 150)), 1.0) * 100
    severity_factor = SEVERITY_SCORE.get(severity, 0.0)
    dns_factor = min(dns_events / float(sat.get("dns_events", 60)), 1.0) * 100

    base = (weights.get("vt", 0.40) * vt_factor
            + weights.get("activity", 0.25) * activity_factor
            + weights.get("severity", 0.20) * severity_factor
            + weights.get("dns", 0.15) * dns_factor)

    bonuses: Dict[str, float] = {}
    if dns_events >= int(params.get("dns_flood_threshold", 25)):
        bonuses["dns_flood"] = float(bonus_cfg.get("dns_flood", 10))
    if targets_critical:
        bonuses["critical_asset"] = float(bonus_cfg.get("critical_asset", 10))

    score = min(100.0, round(base + sum(bonuses.values()), 1))
    factors = {
        "vt_factor": round(vt_factor, 1), "activity_factor": round(activity_factor, 1),
        "severity_factor": severity_factor, "dns_factor": round(dns_factor, 1),
        "base_score": round(base, 1), "bonuses": bonuses, "weights": weights,
    }
    return score, factors


def score_vulnerability(max_cvss: float, critical_cves: int, events: int, params: dict,
                        malicious_contact: bool = False) -> Tuple[float, dict]:
    """Risk score для уязвимости: CVSS + число критичных CVE + частота событий."""
    sat = params.get("saturation", {})
    weights = params.get("weights_vuln", {})
    bonus_cfg = params.get("bonus", {})

    cvss_factor = max(0.0, min(float(max_cvss), 10.0)) * 10
    breadth_factor = min(critical_cves / float(sat.get("critical_cves", 3)), 1.0) * 100
    exposure_factor = min(events / float(sat.get("vuln_events", 50)), 1.0) * 100

    base = (weights.get("cvss", 0.60) * cvss_factor
            + weights.get("breadth", 0.15) * breadth_factor
            + weights.get("exposure", 0.25) * exposure_factor)

    bonuses: Dict[str, float] = {}
    if malicious_contact:
        bonuses["malicious_contact"] = float(bonus_cfg.get("malicious_contact", 15))

    score = min(100.0, round(base + sum(bonuses.values()), 1))
    factors = {
        "cvss_factor": round(cvss_factor, 1), "breadth_factor": round(breadth_factor, 1),
        "exposure_factor": round(exposure_factor, 1), "base_score": round(base, 1),
        "bonuses": bonuses, "weights": weights,
    }
    return score, factors


# --------------------------------------------------------------------------- корреляция
def build_threats(df: pd.DataFrame, vt_results: Dict[str, dict], vuln_results: Dict[str, List[dict]],
                  params: dict, activity: Optional[dict] = None,
                  software: Optional[dict] = None) -> Tuple[List[dict], dict, dict]:
    """Связывает Suricata + VirusTotal + Vulners и формирует список угроз с оценкой риска."""
    networks = parse_networks(params.get("home_net", []))
    activity = activity if activity is not None else aggregate_ip_activity(df, networks)
    software = software if software is not None else extract_software(df, networks)

    threshold = float(params.get("cvss_threshold", 7.0))
    critical_cvss = float(params.get("critical_cvss", 9.0))
    vt_threshold = int(params.get("vt_malicious_threshold", 3))
    dns_threshold = int(params.get("dns_flood_threshold", 25))
    allowlist = set(params.get("allowlist_ips", []))
    levels = params.get("risk_levels", {})

    # 1) уязвимости ПО -> активы с критичными CVE
    product_cves: Dict[str, List[dict]] = {}
    critical_assets: Set[str] = set()
    for product, info in software.items():
        cves = filter_cves(vuln_results.get(product, []), threshold)
        if not cves:
            continue
        product_cves[product] = cves
        if max(c["cvss"] for c in cves) >= critical_cvss:
            critical_assets.update(info["assets"])

    # 2) вредоносные IP по VirusTotal -> активы, с которыми они взаимодействовали
    malicious_contacts: Dict[str, Set[str]] = defaultdict(set)
    for ip, act in activity.items():
        vt = vt_results.get(ip)
        if vt and int(vt.get("malicious", 0)) >= vt_threshold:
            for asset in act.get("targets", []):
                malicious_contacts[asset].add(ip)

    threats: List[dict] = []

    # --- угрозы типа «IP»
    for ip, act in sorted(activity.items()):
        if ip in allowlist:
            continue
        if act["internal"] and act["dns_events"] < dns_threshold:
            continue    # внутренние хосты — только при DNS-аномалии
        vt = vt_results.get(ip)
        linked_critical = sorted(set(act["targets"]) & critical_assets)
        score, factors = score_ip_threat(act, vt, params, bool(linked_critical))
        level = classify_risk(score, levels)

        flags = []
        if vt and vt["malicious"] >= vt_threshold:
            flags.append("virustotal_malicious")
        if act["dns_events"] >= dns_threshold:
            flags.append("dns_flood")
        if act["alerts"]:
            flags.append("suricata_alerts")

        mal = vt["malicious"] if vt else None
        description = (f"{act['events']} событий, {act['alerts']} срабатываний Suricata, "
                       f"DNS-запросов: {act['dns_events']}, VirusTotal malicious: "
                       f"{mal if mal is not None else 'не проверялся'}")
        threats.append({
            "id": f"IP-{ip}",
            "type": "ip_threat",
            "entity": ip,
            "assets": sorted(set(act["targets"])),
            "risk_score": score,
            "risk_level": level,
            "risk_level_ru": RISK_LEVELS_RU[level],
            "sources": ["suricata"] + (["virustotal"] if vt else []),
            "flags": flags,
            "description": description,
            "metrics": {"events": act["events"], "alerts": act["alerts"],
                        "dns_events": act["dns_events"],
                        "unique_dns_queries": act["unique_dns_queries"],
                        "vt_malicious": mal,
                        "vt_suspicious": vt["suspicious"] if vt else None,
                        "max_severity": act["max_severity"],
                        "max_cvss": None, "cve_count": None},
            "factors": factors,
            "evidence": {"top_signatures": act["top_signatures"],
                         "dns_queries_sample": act["dns_queries_sample"],
                         "first_seen": act["first_seen"], "last_seen": act["last_seen"],
                         "virustotal": vt},
            "correlation": {"linked_assets": act["targets"], "critical_assets": linked_critical},
        })

    # --- угрозы типа «уязвимость»
    for product, cves in product_cves.items():
        info = software[product]
        max_cvss = max(c["cvss"] for c in cves)
        critical_count = sum(1 for c in cves if c["cvss"] >= critical_cvss)
        contact_ips = sorted({ip for asset in info["assets"] for ip in malicious_contacts.get(asset, set())})
        score, factors = score_vulnerability(max_cvss, critical_count, info["events"], params, bool(contact_ips))
        level = classify_risk(score, levels)
        version = info["versions"][0] if info["versions"] else "(версия не определена)"
        assets = ", ".join(info["assets"]) or "актив не определён"
        threats.append({
            "id": f"VULN-{product.upper()}",
            "type": "vulnerability",
            "entity": f"{product} {version}",
            "assets": info["assets"],
            "risk_score": score,
            "risk_level": level,
            "risk_level_ru": RISK_LEVELS_RU[level],
            "sources": ["suricata", "vulners"] + (["virustotal"] if contact_ips else []),
            "flags": ["cve_above_threshold"] + (["malicious_contact"] if contact_ips else []),
            "description": (f"{len(cves)} CVE с CVSS >= {threshold}, максимальный CVSS {max_cvss}; "
                            f"активы: {assets}; событий с этим ПО: {info['events']}"),
            "metrics": {"events": info["events"], "alerts": None, "dns_events": None,
                        "unique_dns_queries": None, "vt_malicious": None, "vt_suspicious": None,
                        "max_severity": None, "max_cvss": max_cvss, "cve_count": len(cves)},
            "factors": factors,
            "evidence": {"cves": cves[:5], "signatures": info["evidence"], "versions": info["versions"]},
            "correlation": {"malicious_ips": contact_ips, "linked_assets": info["assets"]},
        })

    threats.sort(key=lambda t: t["risk_score"], reverse=True)
    logger.info("Анализ завершён: угроз %d (критичных активов: %d)", len(threats), len(critical_assets))
    return threats, activity, software


def summarize(threats: List[dict]) -> Dict[str, Any]:
    by_level = {level: 0 for level in RISK_LEVELS_ORDER}
    by_type: Dict[str, int] = {}
    for threat in threats:
        by_level[threat["risk_level"]] = by_level.get(threat["risk_level"], 0) + 1
        by_type[threat["type"]] = by_type.get(threat["type"], 0) + 1
    return {"threats_total": len(threats), "by_level": by_level, "by_type": by_type}
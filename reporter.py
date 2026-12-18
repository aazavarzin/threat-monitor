"""Отчёт (JSON/CSV) и графики (PNG).

ВАЖНО: порядок импортов в этом файле задуман намеренно и защищён от автофиксов.
matplotlib.use("Agg") обязан выполниться ДО импорта matplotlib.pyplot,
иначе pyplot выберет GUI-бэкенд и построение графиков без дисплея
(запуск по расписанию, CI, автотесты) сломается.
Поэтому: # isort: skip_file + метки # noqa: E402 + per-file-ignores в ruff.toml.
"""
# isort: skip_file
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List

import matplotlib

matplotlib.use("Agg")  # бэкенд без GUI: ОБЯЗАТЕЛЬНО до импорта pyplot

import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

from analyzer import RISK_LEVELS_ORDER, RISK_LEVELS_RU, summarize  # noqa: E402
from collectors import write_json_file  # noqa: E402

logger = logging.getLogger(__name__)

# Шрифт с поддержкой кириллицы (поставляется вместе с matplotlib)
plt.rcParams["font.family"] = "DejaVu Sans"

LEVEL_COLORS = {"low": "#4caf50", "medium": "#ffc107", "high": "#ff9800", "critical": "#e53935"}
CSV_COLUMNS = ["id", "type", "entity", "assets", "risk_score", "risk_level", "risk_level_ru",
               "sources", "events", "alerts", "dns_events", "vt_malicious", "vt_suspicious",
               "max_cvss", "cve_count", "cve_ids", "action", "blocked",
               "notification_channels", "description"]


def build_report(threats: List[dict], activity: dict, sources: list, responses: List[dict],
                 meta: Dict[str, Any], params: dict) -> Dict[str, Any]:
    """Собирает итоговый отчёт: сводка, источники, модель риска, угрозы, ошибки."""
    by_id = {r["threat_id"]: r for r in responses}
    items = []
    for threat in threats:
        item = dict(threat)
        item["response"] = by_id.get(threat["id"], {})
        items.append(item)

    summary = summarize(threats)
    summary["events_analyzed"] = meta.get("events_analyzed", 0)
    summary["blocked_ips"] = sorted({r["entity"] for r in responses if r.get("blocked")})
    summary["notifications_sent"] = meta.get("notifications_sent", 0)

    return {
        "tool": "Automated Threat Monitoring & Response",
        "generated_at": meta.get("generated_at"),
        "mode": meta.get("mode"),
        "log_file": meta.get("log_file"),
        "sources": [s.as_dict() for s in sources],
        "summary": summary,
        "risk_model": {
            "formula_ip": "0.40*VT + 0.25*Activity + 0.20*Severity + 0.15*DNS + bonuses",
            "formula_vuln": "0.60*CVSS*10 + 0.15*Breadth + 0.25*Exposure + bonuses",
            "weights_ip": params.get("weights_ip"), "weights_vuln": params.get("weights_vuln"),
            "saturation": params.get("saturation"), "bonus": params.get("bonus"),
            "risk_levels": params.get("risk_levels"),
            "cvss_threshold": params.get("cvss_threshold"),
        },
        "threats": items,
        "errors": [{"source": s.name, "status": s.status, "detail": s.detail}
                   for s in sources if s.status in ("degraded", "unavailable")],
    }


def save_json(report: dict, path: Path) -> Path:
    write_json_file(Path(path), report)
    logger.info("Отчёт JSON сохранён: %s", path)
    return Path(path)


def threats_to_frame(threats: List[dict]) -> pd.DataFrame:
    """Плоская таблица угроз для CSV (пустой список -> таблица только с заголовками)."""
    rows = []
    for threat in threats:
        metrics = threat.get("metrics", {})
        response = threat.get("response", {})
        cves = (threat.get("evidence", {}) or {}).get("cves") or []
        rows.append({
            "id": threat["id"], "type": threat["type"], "entity": threat["entity"],
            "assets": ";".join(threat.get("assets") or []),
            "risk_score": threat["risk_score"], "risk_level": threat["risk_level"],
            "risk_level_ru": threat["risk_level_ru"],
            "sources": ";".join(threat.get("sources") or []),
            "events": metrics.get("events"), "alerts": metrics.get("alerts"),
            "dns_events": metrics.get("dns_events"),
            "vt_malicious": metrics.get("vt_malicious"), "vt_suspicious": metrics.get("vt_suspicious"),
            "max_cvss": metrics.get("max_cvss"), "cve_count": metrics.get("cve_count"),
            "cve_ids": ";".join(c["id"] for c in cves[:5]),
            "action": response.get("action"), "blocked": response.get("blocked"),
            "notification_channels": ";".join(response.get("channels") or []),
            "description": threat.get("description"),
        })
    return pd.DataFrame(rows, columns=CSV_COLUMNS)


def save_csv(threats: List[dict], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig — чтобы Excel на Windows корректно открывал кириллицу
    threats_to_frame(threats).to_csv(path, index=False, encoding="utf-8-sig")
    logger.info("Отчёт CSV сохранён: %s", path)
    return path


def plot_top_ips(activity: dict, threats: List[dict], path: Path, top_n: int = 5) -> Path:
    """График 1 (базовое задание): топ-N IP по числу событий, цвет = уровень риска."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    items = sorted(activity.items(), key=lambda kv: kv[1]["events"], reverse=True)[:top_n]
    levels = {t["entity"]: t["risk_level"] for t in threats if t["type"] == "ip_threat"}

    fig, ax = plt.subplots(figsize=(10, 6))
    if items:
        labels = [ip for ip, _ in items]
        values = [a["events"] for _, a in items]
        colors = [LEVEL_COLORS.get(levels.get(ip), "#9e9e9e") for ip in labels]
        bars = ax.bar(labels, values, color=colors, edgecolor="black", linewidth=0.6)
        ax.bar_label(bars, padding=3)
        handles = [Patch(color=LEVEL_COLORS[lv], label=RISK_LEVELS_RU[lv]) for lv in RISK_LEVELS_ORDER]
        handles.append(Patch(color="#9e9e9e", label="без оценки"))
        ax.legend(handles=handles, title="Уровень риска", loc="upper right")
    else:
        ax.text(0.5, 0.5, "Нет данных о событиях", ha="center", va="center", transform=ax.transAxes)
    ax.set_title(f"Топ-{top_n} IP-адресов по числу событий (Suricata)")
    ax.set_xlabel("IP-адрес")
    ax.set_ylabel("Количество событий")
    ax.grid(axis="y", alpha=0.3)
    ax.set_axisbelow(True)
    plt.xticks(rotation=20, ha="right")
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("График сохранён: %s", path)
    return path


def plot_risk_levels(threats: List[dict], path: Path) -> Path:
    """График 2 (блок А): распределение угроз по уровням риска."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    counts = summarize(threats)["by_level"]
    labels = [RISK_LEVELS_RU[lv] for lv in RISK_LEVELS_ORDER]
    values = [counts.get(lv, 0) for lv in RISK_LEVELS_ORDER]
    colors = [LEVEL_COLORS[lv] for lv in RISK_LEVELS_ORDER]

    fig, ax = plt.subplots(figsize=(9, 6))
    bars = ax.bar(labels, values, color=colors, edgecolor="black", linewidth=0.6)
    ax.bar_label(bars, padding=3)
    ax.set_title("Распределение угроз по уровням риска")
    ax.set_xlabel("Уровень риска")
    ax.set_ylabel("Количество угроз")
    ax.set_ylim(0, max(values + [1]) + 1)
    ax.grid(axis="y", alpha=0.3)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("График сохранён: %s", path)
    return path
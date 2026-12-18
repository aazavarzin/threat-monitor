"""Автоматизированный мониторинг и реагирование на угрозы.

Запуск:  python main.py --mode demo --cvss-threshold 7 --format both
"""
from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from analyzer import (RISK_LEVELS_RU, aggregate_ip_activity, build_threats, extract_software,
                      normalize_events, parse_networks)
from collectors import SuricataCollector, VirusTotalCollector, VulnersCollector
from config import Config, load_config
from demo_data import ensure_demo_data
from reporter import build_report, plot_risk_levels, plot_top_ips, save_csv, save_json
from responder import Notifier, Responder

logger = logging.getLogger(__name__)


def configure_console() -> None:
    """UTF-8 в консоли Windows (иначе возможны UnicodeEncodeError)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def setup_logging(log_file: Path, level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)
    for handler in list(root.handlers):
        root.removeHandler(handler)
    formatter = logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)-12s | %(message)s",
                                  "%Y-%m-%d %H:%M:%S")
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(getattr(logging, level.upper(), logging.INFO))
    console.setFormatter(formatter)
    root.addHandler(console)
    try:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except OSError as exc:
        print(f"[WARN] Не удалось создать файл журнала {log_file}: {exc}")
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("matplotlib").setLevel(logging.WARNING)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Мониторинг угроз: Suricata + VirusTotal + Vulners, анализ, реагирование, отчёт",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--mode", choices=["demo", "live"], help="demo — кэш, live — реальные API")
    parser.add_argument("--logs", help="путь к логу Suricata (eve.json)")
    parser.add_argument("--config", help="путь к config.json")
    parser.add_argument("--env-file", help="путь к .env")
    parser.add_argument("--output-dir", help="каталог для отчётов и графиков")
    parser.add_argument("--cvss-threshold", type=float, help="порог CVSS для отбора уязвимостей")
    parser.add_argument("--dns-threshold", type=int, help="порог DNS-флуда (запросов на хост)")
    parser.add_argument("--format", choices=["json", "csv", "both"], help="формат отчёта")
    parser.add_argument("--top", type=int, help="сколько IP показывать на графике")
    parser.add_argument("--max-ip", type=int, help="лимит IP для проверки через VirusTotal")
    parser.add_argument("--no-notify", action="store_true", help="отключить Telegram и email")
    parser.add_argument("--no-charts", action="store_true", help="не строить графики")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="уровень журнала в консоли")
    return parser.parse_args(argv)


def build_overrides(args: argparse.Namespace) -> Dict[str, Any]:
    overrides = {
        "mode": args.mode, "paths.logs": args.logs, "paths.output": args.output_dir,
        "analysis.cvss_threshold": args.cvss_threshold,
        "analysis.dns_flood_threshold": args.dns_threshold,
        "analysis.top_ip": args.top, "api.vt_max_ips": args.max_ip,
        "report.format": args.format,
    }
    if args.no_notify:
        overrides["notify.telegram_enabled"] = False
        overrides["notify.email_enabled"] = False
    if args.no_charts:
        overrides["report.charts"] = False
    return {k: v for k, v in overrides.items() if v is not None}


def print_summary(report: dict, artifacts: List[Path]) -> None:
    summary = report["summary"]
    print("\n" + "=" * 78)
    print("ИТОГИ АНАЛИЗА")
    print("=" * 78)
    print(f"Событий обработано: {summary['events_analyzed']} | угроз найдено: {summary['threats_total']}")
    print("По уровням риска: " + ", ".join(
        f"{RISK_LEVELS_RU[level]}={count}" for level, count in summary["by_level"].items()))
    if report["threats"]:
        rows = [{"Уровень": t["risk_level_ru"], "Объект": t["entity"], "Тип": t["type"],
                 "Оценка": t["risk_score"], "Действие": t["response"].get("action_title", "")}
                for t in report["threats"]]
        print(pd.DataFrame(rows).to_string(index=False))
    else:
        print("Угроз не обнаружено (или источники данных недоступны).")
    if summary["blocked_ips"]:
        print("Имитация блокировки IP: " + ", ".join(summary["blocked_ips"]))
    if report["errors"]:
        print("Проблемы источников: " + "; ".join(
            f"{e['source']} — {e['detail']}" for e in report["errors"]))
    print("\nАртефакты:")
    for path in artifacts:
        print("  ", path)
    print("=" * 78)


def run_pipeline(cfg: Config) -> dict:
    output_dir = cfg.path("paths.output")
    output_dir.mkdir(parents=True, exist_ok=True)
    logs_path = cfg.path("paths.logs")
    cache_dir = cfg.path("paths.cache")
    params = cfg.get("analysis")

    print("=" * 78)
    print(f"АВТОМАТИЗИРОВАННЫЙ МОНИТОРИНГ И РЕАГИРОВАНИЕ НА УГРОЗЫ | режим: {cfg.mode}")
    print("=" * 78)

    # --- Этап 1. Сбор данных -------------------------------------------------
    if cfg.mode == "demo":
        created = ensure_demo_data(logs_path, cache_dir)
        if created:
            logger.info("Демо-данные подготовлены (%d файлов)", len(created))

    logger.info("[1/5] Сбор данных: %s", logs_path)
    raw_events, suricata_status = SuricataCollector(logs_path).load()
    df = normalize_events(raw_events)
    logger.info("Событий загружено: %d", len(df))

    networks = parse_networks(cfg.get("analysis.home_net", []))
    activity = aggregate_ip_activity(df, networks)
    software = extract_software(df, networks)
    allowlist = set(cfg.get("analysis.allowlist_ips", []))
    candidates = [ip for ip, a in activity.items() if not a["internal"] and ip not in allowlist]
    candidates = candidates[: int(cfg.get("api.vt_max_ips", 10))]

    api_kwargs = dict(cache_dir=cache_dir, mode=cfg.mode,
                      timeout=int(cfg.get("api.timeout", 10)),
                      max_retries=int(cfg.get("api.max_retries", 3)),
                      backoff=float(cfg.get("api.backoff", 5)))
    vt_collector = VirusTotalCollector(api_key=cfg.secret("VT_API_KEY"),
                                       min_interval=float(cfg.get("api.vt_min_interval", 15.0)),
                                       **api_kwargs)
    vulners_collector = VulnersCollector(api_key=cfg.secret("VULNERS_API_KEY"),
                                         size=int(cfg.get("api.vulners_size", 20)), **api_kwargs)

    logger.info("[2/5] Проверка IP через VirusTotal: %d адресов", len(candidates))
    vt_results = {}
    for ip in candidates:
        result = vt_collector.check_ip(ip)
        if result:
            vt_results[ip] = result

    logger.info("[2/5] Поиск уязвимостей через Vulners: %s", ", ".join(software) or "нет данных о ПО")
    vuln_results = {product: vulners_collector.search(product) for product in software}

    sources = [suricata_status, vt_collector.status, vulners_collector.status]
    for source in sources:
        logger.info("Источник %-11s: %-11s (%s), записей: %d",
                    source.name, source.status, source.detail, source.records)

    # --- Этап 2. Анализ и корреляция ----------------------------------------
    logger.info("[3/5] Анализ и корреляция источников")
    threats, activity, software = build_threats(df, vt_results, vuln_results, params, activity, software)

    # --- Этап 3. Реагирование -----------------------------------------------
    logger.info("[4/5] Реагирование на угрозы")
    responder = Responder(cfg, Notifier(cfg), output_dir)
    for threat in threats:
        responder.respond(threat)
    blocklist_path = responder.save_blocklist()

    # --- Этап 4. Отчёт и графики --------------------------------------------
    logger.info("[5/5] Формирование отчёта и графиков")
    meta = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "mode": cfg.mode, "log_file": str(logs_path), "events_analyzed": int(len(df)),
            "notifications_sent": responder.notifications_sent}
    report = build_report(threats, activity, sources, responder.results, meta, params)

    artifacts: List[Path] = []
    fmt = str(cfg.get("report.format", "both"))
    if fmt in ("json", "both"):
        artifacts.append(save_json(report, output_dir / "report.json"))
    if fmt in ("csv", "both"):
        artifacts.append(save_csv(report["threats"], output_dir / "report.csv"))
    if cfg.get("report.charts", True):
        try:
            artifacts.append(plot_top_ips(activity, threats, output_dir / "top_ip.png",
                                          int(cfg.get("analysis.top_ip", 5))))
            artifacts.append(plot_risk_levels(threats, output_dir / "risk_levels.png"))
        except Exception:                      # график не должен ронять весь прогон
            logger.exception("Не удалось построить графики")
    artifacts.append(blocklist_path)

    print_summary(report, artifacts)
    return report


def main(argv: Optional[List[str]] = None) -> int:
    configure_console()
    args = parse_args(argv)
    cfg = load_config(config_file=args.config, env_file=args.env_file, overrides=build_overrides(args))
    setup_logging(cfg.path("paths.log_file"), args.log_level)
    logger.info("Запуск: режим=%s, конфиг=%s", cfg.mode, args.config or "config.json/умолчания")
    try:
        run_pipeline(cfg)
    except Exception:
        logger.exception("Непредвиденная ошибка выполнения — подробности в журнале")
        return 1
    logger.info("Работа завершена успешно")
    return 0


if __name__ == "__main__":
    sys.exit(main())
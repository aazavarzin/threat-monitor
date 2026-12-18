"""Настройки проекта: DEFAULTS -> config.json -> .env -> аргументы командной строки.

Секреты (ключи API, токены, пароли) читаются только из .env / переменных окружения
и никогда не попадают в репозиторий.
"""
from __future__ import annotations

import copy
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent

SECRET_KEYS = (
    "VT_API_KEY", "VULNERS_API_KEY",
    "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID",
    "SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD",
    "EMAIL_FROM", "EMAIL_TO",
)

DEFAULTS: Dict[str, Any] = {
    "mode": "demo",                       # demo = кэш, live = реальные API
    "paths": {
        "logs": "data/eve.json",
        "cache": "data/cache",
        "output": "output",
        "log_file": "logs/monitor.log",
    },
    "analysis": {
        "cvss_threshold": 7.0,            # порог отбора уязвимостей
        "dns_flood_threshold": 25,        # DNS-запросов от одного хоста за прогон
        "top_ip": 5,
        "vt_malicious_threshold": 3,      # сколько движков VT считаем вредоносным IP
        "critical_cvss": 9.0,
        "allowlist_ips": ["8.8.8.8", "1.1.1.1"],
        "home_net": ["10.0.0.0/24", "192.168.0.0/16", "172.16.0.0/12"],
        "saturation": {"vt_detections": 10, "events": 150, "dns_events": 60,
                       "vuln_events": 50, "critical_cves": 3},
        "weights_ip": {"vt": 0.40, "activity": 0.25, "severity": 0.20, "dns": 0.15},
        "weights_vuln": {"cvss": 0.60, "breadth": 0.15, "exposure": 0.25},
        "bonus": {"dns_flood": 10, "critical_asset": 10, "malicious_contact": 15},
        "risk_levels": {"critical": 85, "high": 65, "medium": 40},
    },
    "api": {"timeout": 10, "max_retries": 3, "backoff": 5,
            "vt_min_interval": 15.0, "vt_max_ips": 10, "vulners_size": 20},
    "notify": {"telegram_enabled": False, "email_enabled": False,
               "max_notifications": 10, "smtp_use_tls": True},
    "report": {"format": "both", "charts": True},
}


def load_env_file(path: Path) -> Dict[str, str]:
    """Простой парсер .env (без сторонних зависимостей)."""
    values: Dict[str, str] = {}
    if not path.is_file():
        logger.debug("Файл .env не найден (%s) — используются переменные окружения", path)
        return values
    try:
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            if key.startswith("export "):
                key = key[7:].strip()
            value = value.strip().strip('"').strip("'")
            if key:
                values[key] = value
                os.environ.setdefault(key, value)
    except OSError as exc:
        logger.warning("Не удалось прочитать %s: %s", path, exc)
    return values


def deep_merge(base: dict, override: Optional[dict]) -> dict:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class Config:
    """Доступ к настройкам по точечному ключу: cfg.get('analysis.cvss_threshold')."""

    def __init__(self, data: dict, secrets: Dict[str, str], base_dir: Path = BASE_DIR):
        self.data = data
        self.secrets = secrets
        self.base_dir = Path(base_dir)

    def get(self, key: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in key.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, key: str, value: Any) -> None:
        parts = key.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value

    def path(self, key: str) -> Path:
        p = Path(str(self.get(key)))
        return p if p.is_absolute() else (self.base_dir / p)

    def secret(self, name: str, default: str = "") -> str:
        return self.secrets.get(name) or os.environ.get(name, "") or default

    @property
    def mode(self) -> str:
        return str(self.get("mode", "demo"))


def load_config(config_file: Optional[str] = None,
                env_file: Optional[str] = None,
                overrides: Optional[Dict[str, Any]] = None) -> Config:
    data = copy.deepcopy(DEFAULTS)

    cfg_path = Path(config_file) if config_file else BASE_DIR / "config.json"
    if not cfg_path.is_absolute():
        cfg_path = BASE_DIR / cfg_path
    if cfg_path.is_file():
        try:
            user_data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            if isinstance(user_data, dict):
                data = deep_merge(data, user_data)
            else:
                logger.warning("config.json должен содержать объект — используются умолчания")
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("config.json повреждён (%s) — используются умолчания", exc)
    else:
        logger.info("config.json не найден — используются значения по умолчанию")

    env_path = Path(env_file) if env_file else BASE_DIR / ".env"
    if not env_path.is_absolute():
        env_path = BASE_DIR / env_path
    env_values = load_env_file(env_path)
    secrets = {k: env_values.get(k) or os.environ.get(k, "") for k in SECRET_KEYS}

    cfg = Config(data, secrets)
    for key, value in (overrides or {}).items():
        if value is not None:
            cfg.set(key, value)
    return cfg
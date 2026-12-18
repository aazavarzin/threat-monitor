"""Сбор данных: логи Suricata, API VirusTotal, API Vulners.

В demo-режиме ответы API берутся из локального кэша data/cache, поэтому скрипт
работает автономно: без интернета и без ключей. Любая ошибка источника
(таймаут, 429, битый файл) приводит к деградации источника, а не к падению скрипта.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

logger = logging.getLogger(__name__)

VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
VULNERS_SEARCH_URL = "https://vulners.com/api/v3/search/lucene/"


@dataclass
class SourceStatus:
    name: str
    status: str = "ok"          # ok | demo | degraded | unavailable
    detail: str = ""
    records: int = 0

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


def safe_filename(value: str) -> str:
    return re.sub(r"[^0-9A-Za-z_.-]+", "_", str(value))


def read_json_file(path: Path) -> Optional[Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Файл %s недоступен или повреждён: %s", path.name, exc)
        return None


def write_json_file(path: Path, payload: Any) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        logger.warning("Не удалось сохранить %s: %s", path, exc)


def http_json(session, method: str, url: str, *, headers=None, json_body=None,
              timeout: int = 10, max_retries: int = 3,
              backoff: float = 5) -> Tuple[Optional[Any], Optional[str]]:
    """HTTP-запрос с повторами. Возвращает (данные, ошибка) и не бросает исключений."""
    last_error = "неизвестная ошибка"
    attempts = max(1, int(max_retries))
    for attempt in range(1, attempts + 1):
        try:
            response = session.request(method, url, headers=headers, json=json_body, timeout=timeout)
        except requests.exceptions.Timeout:
            last_error = f"таймаут {timeout} с"
        except requests.exceptions.RequestException as exc:
            last_error = f"сетевая ошибка: {exc.__class__.__name__}"
        else:
            code = response.status_code
            if code == 429:
                last_error = "превышен лимит запросов (HTTP 429)"
                try:
                    wait = float(response.headers.get("Retry-After", backoff * attempt))
                except (TypeError, ValueError):
                    wait = backoff * attempt
                wait = min(max(wait, 0.0), 60.0)
                logger.warning("HTTP 429 от %s — пауза %.1f с и повтор", url, wait)
                time.sleep(wait)
                continue
            if code in (401, 403):
                return None, f"доступ запрещён (HTTP {code}) — проверьте ключ API"
            if 500 <= code < 600:
                last_error = f"ошибка сервера (HTTP {code})"
            elif code >= 400:
                return None, f"HTTP {code}"
            else:
                try:
                    return response.json(), None
                except ValueError:
                    return None, "ответ не является корректным JSON"
        if attempt < attempts:
            time.sleep(max(0.0, backoff * attempt))
    return None, last_error


class SuricataCollector:
    """Читает eve.json (JSON Lines). Битые строки пропускаются с предупреждением."""

    name = "suricata"

    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> Tuple[List[dict], SourceStatus]:
        if not self.path.is_file():
            msg = f"файл логов не найден: {self.path}"
            logger.error("Suricata: %s", msg)
            return [], SourceStatus(self.name, "unavailable", msg, 0)

        events: List[dict] = []
        broken = 0
        try:
            with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                for lineno, raw in enumerate(fh, 1):
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        broken += 1
                        logger.warning("Suricata: строка %d повреждена — пропущена", lineno)
                        continue
                    if isinstance(obj, dict):
                        events.append(obj)
                    elif isinstance(obj, list):
                        events.extend(item for item in obj if isinstance(item, dict))
                    else:
                        broken += 1
        except OSError as exc:
            msg = f"не удалось прочитать файл: {exc}"
            logger.error("Suricata: %s", msg)
            return [], SourceStatus(self.name, "unavailable", msg, 0)

        if not events:
            return [], SourceStatus(self.name, "unavailable", "в логах нет корректных событий", 0)
        status = "degraded" if broken else "ok"
        detail = f"пропущено повреждённых строк: {broken}" if broken else "логи прочитаны полностью"
        logger.info("Suricata: событий %d (%s)", len(events), detail)
        return events, SourceStatus(self.name, status, detail, len(events))


class _ApiCollector:
    """Общая логика: кэш, режим demo/live, деградация источника."""

    def __init__(self, name: str, api_key: str, cache_dir: Path, mode: str,
                 timeout: int, max_retries: int, backoff: float, session=None):
        self.name = name
        self.api_key = (api_key or "").strip()
        self.cache_dir = Path(cache_dir)
        self.mode = mode
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff = backoff
        self._session = session
        self._blocked = False
        self.status = SourceStatus(name, "ok", "", 0)
        if not self.live:
            self.status.status = "demo"
            self.status.detail = ("demo-режим: ответы из локального кэша" if mode == "demo"
                                  else "ключ API не задан: ответы из локального кэша")

    @property
    def live(self) -> bool:
        return self.mode != "demo" and bool(self.api_key)

    def session(self):
        if self._session is None:
            self._session = requests.Session()
        return self._session

    def _degrade(self, detail: str) -> None:
        self.status.status = "degraded"
        self.status.detail = detail
        logger.warning("%s: %s", self.name, detail)


class VirusTotalCollector(_ApiCollector):
    """Проверка IP-адресов через VirusTotal API v3 (или кэш)."""

    def __init__(self, api_key: str, cache_dir: Path, mode: str = "demo", timeout: int = 10,
                 max_retries: int = 3, backoff: float = 5, min_interval: float = 15.0, session=None):
        super().__init__("virustotal", api_key, cache_dir, mode, timeout, max_retries, backoff, session)
        self.min_interval = float(min_interval)   # бесплатный тариф: ~4 запроса/мин
        self._last_call = 0.0

    def cache_path(self, ip: str) -> Path:
        return self.cache_dir / f"virustotal_ip_{safe_filename(ip)}.json"

    def _throttle(self) -> None:
        if self.min_interval <= 0:
            return
        delta = time.monotonic() - self._last_call
        if self._last_call and delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last_call = time.monotonic()

    def check_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        cached = read_json_file(self.cache_path(ip))
        if cached is not None:
            self.status.records += 1
            return self._normalize(ip, cached, "cache")
        if not self.live:
            self._degrade(f"нет кэша для {ip}")
            return None
        if self._blocked:
            return None
        self._throttle()
        payload, error = http_json(
            self.session(), "GET", VT_IP_URL.format(ip=ip),
            headers={"x-apikey": self.api_key, "Accept": "application/json"},
            timeout=self.timeout, max_retries=self.max_retries, backoff=self.backoff,
        )
        if error:
            self._degrade(f"{ip}: {error}")
            if "доступ запрещён" in error:
                self._blocked = True
            return None
        write_json_file(self.cache_path(ip), payload)
        self.status.records += 1
        return self._normalize(ip, payload, "api")

    @staticmethod
    def _normalize(ip: str, payload: Any, origin: str) -> Dict[str, Any]:
        attributes = ((payload or {}).get("data") or {}).get("attributes") or {}
        stats = attributes.get("last_analysis_stats") or {}

        def num(key: str) -> int:
            try:
                return int(stats.get(key, 0) or 0)
            except (TypeError, ValueError):
                return 0

        return {
            "ip": ip,
            "malicious": num("malicious"),
            "suspicious": num("suspicious"),
            "harmless": num("harmless"),
            "undetected": num("undetected"),
            "reputation": int(attributes.get("reputation", 0) or 0),
            "country": attributes.get("country", ""),
            "as_owner": attributes.get("as_owner", ""),
            "origin": origin,
        }


class VulnersCollector(_ApiCollector):
    """Поиск уязвимостей по названию продукта через Vulners API (или кэш)."""

    def __init__(self, api_key: str, cache_dir: Path, mode: str = "demo", timeout: int = 10,
                 max_retries: int = 3, backoff: float = 5, size: int = 20, session=None):
        super().__init__("vulners", api_key, cache_dir, mode, timeout, max_retries, backoff, session)
        self.size = int(size)

    def cache_path(self, product: str) -> Path:
        return self.cache_dir / f"vulners_{safe_filename(product.lower())}.json"

    def search(self, product: str) -> List[Dict[str, Any]]:
        cached = read_json_file(self.cache_path(product))
        if cached is not None:
            cves = self._parse(cached)
            self.status.records += len(cves)
            return cves
        if not self.live:
            self._degrade(f"нет кэша для продукта {product}")
            return []
        if self._blocked:
            return []
        body = {"query": f'type:cve AND title:"{product}"', "size": self.size,
                "fields": ["id", "title", "cvss", "published", "href"]}
        payload, error = http_json(
            self.session(), "POST", VULNERS_SEARCH_URL,
            headers={"X-Api-Key": self.api_key, "Content-Type": "application/json",
                     "Accept": "application/json"},
            json_body=body, timeout=self.timeout,
            max_retries=self.max_retries, backoff=self.backoff,
        )
        if error:
            self._degrade(f"{product}: {error}")
            if "доступ запрещён" in error:
                self._blocked = True
            return []
        write_json_file(self.cache_path(product), payload)
        cves = self._parse(payload)
        self.status.records += len(cves)
        return cves

    @staticmethod
    def _parse(payload: Any) -> List[Dict[str, Any]]:
        if not isinstance(payload, dict):
            return []
        if str(payload.get("result", "OK")).upper() != "OK":
            logger.warning("Vulners вернул результат %s", payload.get("result"))
            return []
        items = ((payload.get("data") or {}).get("search")) or []
        out: Dict[str, Dict[str, Any]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            src = item.get("_source") if isinstance(item.get("_source"), dict) else item
            raw_cvss = src.get("cvss")
            score = raw_cvss.get("score") if isinstance(raw_cvss, dict) else raw_cvss
            try:
                score = float(score or 0)
            except (TypeError, ValueError):
                score = 0.0
            cve_id = src.get("id") or item.get("_id") or ""
            if not cve_id:
                continue
            out[cve_id] = {
                "id": cve_id,
                "title": src.get("title", ""),
                "cvss": round(score, 1),
                "published": str(src.get("published", ""))[:10],
                "url": src.get("href") or f"https://vulners.com/cve/{cve_id}",
            }
        return sorted(out.values(), key=lambda c: c["cvss"], reverse=True)
"""Реагирование: действие зависит от уровня риска. Блокировка — только имитация."""
from __future__ import annotations

import logging
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List

import requests

from collectors import write_json_file

logger = logging.getLogger(__name__)

ACTION_TITLES = {
    "block_ip": "имитация блокировки IP + уведомление",
    "urgent_patch": "срочное обновление ПО + уведомление",
    "notify": "уведомление",
    "warn": "предупреждение в консоль",
    "log_only": "запись в журнал",
}
LOG_LEVELS = {"critical": logging.CRITICAL, "high": logging.WARNING,
              "medium": logging.INFO, "low": logging.INFO}


def decide_action(risk_level: str, threat_type: str) -> str:
    if risk_level == "critical":
        return "block_ip" if threat_type == "ip_threat" else "urgent_patch"
    if risk_level == "high":
        return "notify"
    if risk_level == "medium":
        return "warn"
    return "log_only"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Notifier:
    """Консоль + опциональные Telegram и email. Отсутствие настроек — не ошибка."""

    def __init__(self, cfg):
        self.cfg = cfg

    def send(self, subject: str, text: str) -> List[str]:
        channels: List[str] = []
        if self.cfg.get("notify.telegram_enabled", False) and self._telegram(text):
            channels.append("telegram")
        if self.cfg.get("notify.email_enabled", False) and self._email(subject, text):
            channels.append("email")
        return channels

    def _telegram(self, text: str) -> bool:
        token = self.cfg.secret("TELEGRAM_BOT_TOKEN")
        chat_id = self.cfg.secret("TELEGRAM_CHAT_ID")
        if not token or not chat_id:
            logger.info("Telegram не настроен (TELEGRAM_BOT_TOKEN/CHAT_ID) — уведомление пропущено")
            return False
        try:
            response = requests.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": chat_id, "text": text[:4000]}, timeout=15,
            )
            if response.status_code == 200:
                return True
            logger.warning("Telegram вернул HTTP %s", response.status_code)
        except requests.RequestException as exc:
            logger.warning("Не удалось отправить уведомление в Telegram: %s", exc)
        return False

    def _email(self, subject: str, text: str) -> bool:
        host = self.cfg.secret("SMTP_HOST")
        sender = self.cfg.secret("EMAIL_FROM") or self.cfg.secret("SMTP_USER")
        recipient = self.cfg.secret("EMAIL_TO")
        user, password = self.cfg.secret("SMTP_USER"), self.cfg.secret("SMTP_PASSWORD")
        if not host or not sender or not recipient:
            logger.info("Email не настроен (SMTP_HOST/EMAIL_FROM/EMAIL_TO) — уведомление пропущено")
            return False
        try:
            port = int(self.cfg.secret("SMTP_PORT") or 465)
        except ValueError:
            port = 465

        message = EmailMessage()
        message["Subject"], message["From"], message["To"] = subject, sender, recipient
        message.set_content(text)
        context = ssl.create_default_context()
        try:
            if port == 465:
                with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as smtp:
                    if user and password:
                        smtp.login(user, password)
                    smtp.send_message(message)
            else:
                with smtplib.SMTP(host, port, timeout=15) as smtp:
                    if self.cfg.get("notify.smtp_use_tls", True):
                        smtp.starttls(context=context)
                    if user and password:
                        smtp.login(user, password)
                    smtp.send_message(message)
            return True
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            logger.warning("Не удалось отправить email: %s", exc)
            return False


class Responder:
    def __init__(self, cfg, notifier: Notifier, output_dir: Path):
        self.cfg = cfg
        self.notifier = notifier
        self.output_dir = Path(output_dir)
        self.max_notifications = int(cfg.get("notify.max_notifications", 10))
        self.notifications_sent = 0
        self.blocked: List[Dict[str, Any]] = []
        self.results: List[Dict[str, Any]] = []

    def respond(self, threat: Dict[str, Any]) -> Dict[str, Any]:
        level = threat["risk_level"]
        action = decide_action(level, threat["type"])
        entity, score = threat["entity"], threat["risk_score"]
        channels: List[str] = []
        blocked = False

        if action != "log_only":
            channels.append("console")
            print(f"[{level.upper():8}] {entity} | risk={score} | {threat['description']}")

        if action == "block_ip":
            blocked = True
            self.blocked.append({"ip": entity, "risk_score": score, "reason": threat["description"],
                                 "timestamp": utc_now(), "simulated": True})
            print(f"           -> ИМИТАЦИЯ БЛОКИРОВКИ IP {entity} (правила МСЭ не изменяются)")
        elif action == "urgent_patch":
            print(f"           -> ТРЕБУЕТСЯ СРОЧНОЕ ОБНОВЛЕНИЕ: {entity} "
                  f"(активы: {', '.join(threat['assets']) or 'не определены'})")

        if action in ("block_ip", "urgent_patch", "notify"):
            if self.notifications_sent < self.max_notifications:
                subject = f"[Threat Monitor] {level.upper()}: {entity}"
                text = (f"Уровень риска: {level} ({threat['risk_level_ru']})\n"
                        f"Оценка: {score}\nОбъект: {entity}\n"
                        f"Источники: {', '.join(threat['sources'])}\n"
                        f"Детали: {threat['description']}\nДействие: {ACTION_TITLES[action]}")
                channels.extend(self.notifier.send(subject, text))
                self.notifications_sent += 1
            else:
                logger.info("Лимит уведомлений исчерпан — отправка пропущена для %s", entity)

        logger.log(LOG_LEVELS.get(level, logging.INFO),
                   "Реагирование: %s | уровень=%s | оценка=%s | действие=%s | каналы=%s",
                   entity, level, score, action, ",".join(channels) or "журнал")

        result = {"threat_id": threat["id"], "entity": entity, "action": action,
                  "action_title": ACTION_TITLES[action], "blocked": blocked,
                  "channels": channels, "risk_level": level}
        self.results.append(result)
        return result

    def save_blocklist(self) -> Path:
        path = self.output_dir / "blocked_ips.json"
        write_json_file(path, {"simulated": True, "generated_at": utc_now(),
                               "note": "Имитация блокировки. Реальные правила МСЭ не изменялись.",
                               "blocked": self.blocked})
        return path
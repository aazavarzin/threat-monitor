"""Сквозной тест: отчёт, CSV и оба графика создаются, реагирование различается."""
from config import BASE_DIR, load_config
from demo_data import ensure_demo_data
from main import run_pipeline
from responder import decide_action


def test_response_matrix():
    assert decide_action("critical", "ip_threat") == "block_ip"
    assert decide_action("critical", "vulnerability") == "urgent_patch"
    assert decide_action("high", "ip_threat") == "notify"
    assert decide_action("medium", "ip_threat") == "warn"
    assert decide_action("low", "ip_threat") == "log_only"


def test_full_demo_run(tmp_path):
    ensure_demo_data(BASE_DIR / "data" / "eve.json", BASE_DIR / "data" / "cache")
    cfg = load_config(overrides={
        "paths.output": str(tmp_path),
        "paths.log_file": str(tmp_path / "logs" / "test.log"),
        "notify.telegram_enabled": False, "notify.email_enabled": False,
    })
    report = run_pipeline(cfg)

    assert (tmp_path / "report.json").is_file()
    assert (tmp_path / "report.csv").is_file()
    assert (tmp_path / "top_ip.png").is_file()
    assert (tmp_path / "risk_levels.png").is_file()
    assert report["summary"]["threats_total"] > 0
    assert {"low", "medium", "high", "critical"} <= {t["risk_level"] for t in report["threats"]}
    assert report["summary"]["blocked_ips"]
    assert all("risk_score" in t and "risk_level" in t for t in report["threats"])
    assert {s["name"] for s in report["sources"]} == {"suricata", "virustotal", "vulners"}
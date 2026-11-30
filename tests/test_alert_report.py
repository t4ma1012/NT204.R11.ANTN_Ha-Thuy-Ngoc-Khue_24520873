import json
from pathlib import Path

from src.alert.alert_manager import AlertManager
from src.alert.config import load_config

TEST_DIR = Path(__file__).resolve().parents[1] / "TEST" / "BT4"

REQUIRED_ALERT_FIELDS = {
    "alert_id", "timestamp", "sid", "msg", "severity", "src_ip", "src_port",
    "dst_ip", "dst_port", "protocol", "application_protocol", "flow_id",
    "first_seen", "last_seen", "count",
}


def read_input(case):
    return json.loads((TEST_DIR / case / "input.json").read_text(encoding="utf-8"))


def write_output(case, data):
    (TEST_DIR / case / "output.json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def test_tc01_valid_detection_event_creates_alert():
    events = read_input("TC01")["detection_events"]
    manager = AlertManager(load_config())

    results = [manager.process(event) for event in events]
    alerts = [result["alert"] for result in results]
    write_output("TC01", {"results": results})

    assert [result["status"] for result in results] == ["created", "created"]
    for alert in alerts:
        assert REQUIRED_ALERT_FIELDS <= alert.keys()
    assert len({alert["alert_id"] for alert in alerts}) == 2

    first, second = alerts
    assert first["sid"] == 1000050
    assert first["timestamp"] == "2026-11-02T09:00:00Z"
    assert first["severity"] == "CRITICAL"
    assert first["flow_id"] == "TCP-10.0.0.5:52133-192.168.1.20:80"
    assert first["application_protocol"] == "HTTP"
    # string SID, local-offset timestamp and lowercase protocol are normalized
    assert second["sid"] == 1000060
    assert second["timestamp"] == "2026-11-02T09:05:30Z"
    assert second["protocol"] == "UDP"
    assert second["severity"] == "HIGH"


def test_tc02_priority_maps_to_configured_severity():
    data = read_input("TC02")
    manager = AlertManager(load_config(overrides=data["config_overrides"]))

    alerts = [manager.process(event)["alert"] for event in data["detection_events"]]
    write_output(
        "TC02",
        {"severity_by_sid": {alert["sid"]: alert["severity"] for alert in alerts}},
    )

    assert [alert["severity"] for alert in alerts] == data["expected_severity"]
    # same priority gives a different severity under the default config file
    assert AlertManager(load_config()).map_severity(2) == "HIGH"

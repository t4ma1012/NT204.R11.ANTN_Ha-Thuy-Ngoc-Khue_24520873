import json
from pathlib import Path

import pytest

from src.alert.alert_manager import AlertManager, format_alert
from src.alert.config import load_config
from src.alert.repository import AlertRepository, create_repository
from src.report.report_generator import ReportGenerator, to_text, write_report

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


def test_tc03_event_missing_fields_is_rejected_or_partial():
    events = read_input("TC03")["detection_events"]
    manager = AlertManager(load_config())

    results = [manager.process(event) for event in events]
    write_output("TC03", {"results": results})

    assert [result["status"] for result in results] == [
        "rejected", "rejected", "rejected", "rejected", "rejected", "partial", "created",
    ]
    assert results[0]["reason"] == "missing required fields: sid"
    assert results[1]["reason"] == "missing required fields: timestamp, dst_ip"
    assert results[2]["reason"].startswith("invalid field value")
    assert results[3]["reason"].startswith("invalid field value")
    assert results[4]["reason"] == "event is not a JSON object"
    assert all("alert" not in result for result in results[:5])
    assert results[5]["missing_fields"] == [
        "msg", "src_port", "dst_port", "application_protocol", "flow_id",
    ]
    assert results[5]["alert"]["sid"] == 3000006
    assert results[5]["alert"]["flow_id"] is None


def test_tc04_alerts_below_min_severity_are_filtered():
    data = read_input("TC04")
    manager = AlertManager(load_config(overrides=data["config_overrides"]))

    results = [manager.process(event) for event in data["detection_events"]]
    write_output("TC04", {"min_severity": "HIGH", "results": results})

    assert [result["status"] for result in results] == [
        "created", "created", "filtered", "filtered",
    ]
    assert [result["alert"]["severity"] for result in results[:2]] == ["CRITICAL", "HIGH"]
    assert results[2]["reason"] == "severity MEDIUM is below minimum HIGH"
    assert results[3]["reason"] == "severity LOW is below minimum HIGH"
    assert all("alert" not in result for result in results[2:])
    # default config keeps everything (min_severity LOW)
    default_manager = AlertManager(load_config())
    assert all(
        default_manager.process(event)["status"] == "created"
        for event in data["detection_events"]
    )


def test_tc05_suppressed_sid_is_not_kept_as_alert():
    data = read_input("TC05")
    manager = AlertManager(load_config(overrides=data["config_overrides"]))

    results = [manager.process(event) for event in data["detection_events"]]
    write_output("TC05", {"results": results})

    assert [result["status"] for result in results] == [
        "created", "filtered", "filtered", "filtered",
    ]
    assert results[1]["reason"] == "sid 5000002 is suppressed"
    assert results[2]["reason"] == "sid 5000003 is suppressed"
    assert results[3]["reason"] == "src_ip 10.0.0.99 is ignored"
    assert all("alert" not in result for result in results[1:])


def test_tc06_different_events_create_independent_alerts():
    data = read_input("TC06")
    manager = AlertManager(load_config(overrides=data["config_overrides"]))

    results = [manager.process(event) for event in data["detection_events"]]
    alerts = [result["alert"] for result in results]
    write_output("TC06", {"results": results})

    # each event differs from the first in exactly one key part: src_ip, sid, dst_ip
    assert [result["status"] for result in results] == ["created"] * 4
    assert len({alert["alert_id"] for alert in alerts}) == 4
    assert all(alert["count"] == 1 for alert in alerts)
    assert len(manager.groups) == 4


def test_tc07_repeated_events_in_window_are_aggregated():
    data = read_input("TC07")
    manager = AlertManager(load_config(overrides=data["config_overrides"]))

    results = [manager.process(event) for event in data["detection_events"]]
    groups = list(manager.groups.values())
    write_output(
        "TC07",
        {"statuses": [result["status"] for result in results], "alert_groups": groups},
    )

    assert [result["status"] for result in results] == [
        "partial", "aggregated", "aggregated", "created", "aggregated",
    ]
    assert len(groups) == 2
    brute_force = manager.groups[(7000001, "10.0.0.7", "192.168.1.25")]
    assert brute_force["count"] == 4
    # out-of-order event (15:00:05) moves first_seen back
    assert brute_force["first_seen"] == "2026-11-02T15:00:05Z"
    assert brute_force["last_seen"] == "2026-11-02T15:01:00Z"
    assert results[1]["alert"]["alert_id"] == results[0]["alert"]["alert_id"]
    assert manager.groups[(7000099, "10.0.0.8", "192.168.1.25")]["count"] == 1


def unique_alerts(results):
    alerts = {}
    for result in results:
        if "alert" in result:
            alerts[result["alert"]["alert_id"]] = result["alert"]
    return list(alerts.values())


def test_tc08_event_outside_window_starts_new_group():
    data = read_input("TC08")
    events = data["detection_events"]
    manager = AlertManager(load_config(overrides=data["config_overrides"]))

    results = [manager.process(event) for event in events]
    groups = unique_alerts(results)
    disabled = AlertManager(
        load_config(overrides={"aggregation": {"enabled": False, "window_seconds": 60}})
    )
    disabled_statuses = [disabled.process(event)["status"] for event in events]
    write_output(
        "TC08",
        {
            "statuses": [result["status"] for result in results],
            "alert_groups": groups,
            "statuses_with_aggregation_disabled": disabled_statuses,
        },
    )

    # 16:01:00 is exactly 60s after first_seen (inside), 16:01:01 is 61s (outside)
    assert [result["status"] for result in results] == [
        "created", "aggregated", "created", "aggregated",
    ]
    assert [(g["first_seen"], g["last_seen"], g["count"]) for g in groups] == [
        ("2026-11-02T16:00:00Z", "2026-11-02T16:01:00Z", 2),
        ("2026-11-02T16:01:01Z", "2026-11-02T16:01:30Z", 2),
    ]
    assert groups[0]["alert_id"] != groups[1]["alert_id"]
    assert disabled_statuses == ["created"] * 4


def test_tc09_repository_saves_and_reloads_alerts(tmp_path):
    data = read_input("TC09")
    config = load_config(overrides=data["config_overrides"])
    storage_path = Path(config["storage"]["path"])
    if not storage_path.is_absolute():
        storage_path = TEST_DIR.parents[1] / storage_path
    config["storage"] = {"type": "jsonl", "path": str(storage_path)}
    storage_path.unlink(missing_ok=True)

    manager = AlertManager(config, create_repository(config))
    results = [manager.process(event) for event in data["detection_events"]]

    # a fresh repository object reads back only from the file on disk
    reloaded = create_repository(config).load_all()
    write_output(
        "TC09",
        {
            "statuses": [result["status"] for result in results],
            "storage_path": data["config_overrides"]["storage"]["path"],
            "reloaded_alerts": reloaded,
        },
    )

    assert [result["status"] for result in results] == [
        "created", "aggregated", "created", "filtered", "rejected",
    ]
    assert reloaded == list(manager.groups.values())
    assert len(reloaded) == 2
    for alert in reloaded:
        assert REQUIRED_ALERT_FIELDS <= alert.keys()
    sql_injection = reloaded[0]
    assert sql_injection["count"] == 2
    assert sql_injection["last_seen"] == "2026-11-02T17:00:20Z"
    assert sql_injection["classtype"] == "web-application-attack"
    assert len(storage_path.read_text(encoding="utf-8").splitlines()) == 2

    # corrupt line in the file does not crash loading
    broken = tmp_path / "alerts.jsonl"
    broken.write_text(json.dumps(reloaded[1]) + "\n{not json\n", encoding="utf-8")
    assert AlertRepository(broken).load_all() == [reloaded[1]]

    with pytest.raises(ValueError):
        create_repository({"storage": {"type": "mysql", "path": "x"}})


def build_repository(case, overrides):
    """Process a case's detection events into a fresh JSONL store under TEST/BT4/<case>."""
    config = load_config(overrides=overrides)
    storage_path = TEST_DIR.parents[1] / config["storage"]["path"]
    storage_path.unlink(missing_ok=True)
    config["storage"] = {"type": "jsonl", "path": str(storage_path)}
    repository = create_repository(config)
    manager = AlertManager(config, repository)
    for event in read_input(case)["detection_events"]:
        manager.process(event)
    return config, repository


def test_tc10_query_by_time_and_other_criteria():
    data = read_input("TC10")
    _, repository = build_repository("TC10", data["config_overrides"])

    answers = []
    for query in data["queries"]:
        found = repository.query(**query["criteria"])
        answers.append(
            {
                "name": query["name"],
                "criteria": query["criteria"],
                "sids": [alert["sid"] for alert in found],
                "alert_ids": [alert["alert_id"] for alert in found],
            }
        )
    write_output("TC10", {"stored_alerts": len(repository.load_all()), "queries": answers})

    assert len(repository.load_all()) == 6
    for query, answer in zip(data["queries"], answers):
        assert answer["sids"] == query["expected_sids"], query["name"]


def test_tc11_report_severity_statistics():
    data = read_input("TC11")
    config, repository = build_repository("TC11", data["config_overrides"])
    generator = ReportGenerator(repository, config["report"]["top_n"])

    report = generator.generate(data["period"]["from"], data["period"]["to"])
    empty = generator.generate("2026-12-01T00:00:00Z", "2026-12-01T23:59:59Z")
    write_output("TC11", {"report": report, "empty_period_report": empty})

    expected = data["expected"]
    assert report["period"] == {"from": "2026-11-05T00:00:00Z", "to": "2026-11-05T23:59:59Z"}
    assert report["total_alerts"] == expected["total_alerts"]
    assert report["total_events"] == expected["total_events"]
    assert report["severity_distribution"] == expected["severity_distribution"]
    assert sum(report["severity_distribution"].values()) == report["total_alerts"]
    # the 2026-11-04 alert is stored but outside the period
    assert len(repository.load_all()) == 7
    assert empty["total_alerts"] == 0 and empty["total_events"] == 0
    assert set(empty["severity_distribution"].values()) == {0}


def test_tc12_top_n_sid_classtype_and_ip():
    data = read_input("TC12")
    config, repository = build_repository("TC12", data["config_overrides"])
    report = ReportGenerator(repository, config["report"]["top_n"]).generate(
        data["period"]["from"], data["period"]["to"]
    )
    write_output("TC12", {"report": report})

    def as_rows(entries, field):
        return [[entry[field], entry["alerts"], entry["events"]] for entry in entries]

    expected = data["expected"]
    assert report["top_n"] == 3
    assert report["total_alerts"] == 12 and report["total_events"] == 14
    assert as_rows(report["by_sid"], "sid") == expected["by_sid"]
    assert as_rows(report["top_sids"], "sid") == expected["top_sids"]
    assert report["top_sids"][0]["msg"] == "Web shell upload"
    assert as_rows(report["top_classtypes"], "classtype") == expected["top_classtypes"]
    assert report["by_classtype"][-1]["classtype"] == "unknown"
    assert as_rows(report["top_src_ips"], "src_ip") == expected["top_src_ips"]
    assert as_rows(report["top_dst_ips"], "dst_ip") == expected["top_dst_ips"]


def test_tc13_protocol_and_time_statistics():
    data = read_input("TC13")
    config, repository = build_repository("TC13", data["config_overrides"])
    report = ReportGenerator(repository, config["report"]["top_n"]).generate(
        data["period"]["from"], data["period"]["to"]
    )
    write_output("TC13", {"report": report})

    def as_rows(entries, field):
        return [[entry[field], entry["alerts"], entry["events"]] for entry in entries]

    expected = data["expected"]
    assert report["total_alerts"] == 8 and report["total_events"] == 9
    assert as_rows(report["by_protocol"], "protocol") == expected["by_protocol"]
    assert (
        as_rows(report["by_application_protocol"], "application_protocol")
        == expected["by_application_protocol"]
    )
    assert as_rows(report["alerts_per_hour"], "hour") == expected["alerts_per_hour"]
    for breakdown in ("by_protocol", "by_application_protocol", "alerts_per_hour"):
        assert sum(entry["alerts"] for entry in report[breakdown]) == report["total_alerts"]


def test_tc14_report_output_text_and_json_are_consistent():
    data = read_input("TC14")
    config, repository = build_repository("TC14", data["config_overrides"])
    generator = ReportGenerator(repository, config["report"]["top_n"])
    report = generator.generate(data["period"]["from"], data["period"]["to"])

    text_path = TEST_DIR / "TC14" / "report.txt"
    json_path = TEST_DIR / "TC14" / "report.json"
    write_report(report, text_path, json_path)
    text = text_path.read_text(encoding="utf-8")
    saved = json.loads(json_path.read_text(encoding="utf-8"))

    # human-readable header matches expected numbers
    assert text.splitlines()[:5] == data["expected_text_lines"]
    # JSON file round-trips and the text is rebuilt from it identically
    assert saved == report
    assert to_text(saved) == text
    # report numbers agree with the repository contents for the same period
    stored = repository.query(data["period"]["from"], data["period"]["to"])
    assert saved["total_alerts"] == len(stored) == 8
    assert saved["total_events"] == sum(alert["count"] for alert in stored) == 10
    assert len(repository.load_all()) == 9  # one alert on 2026-11-09 is outside the period
    for section in ("Top 3 SIDs", "Top 3 classtypes", "Top 3 source IPs", "Top 3 destination IPs",
                    "Transport protocols", "Application protocols", "Alerts per hour", "Latest alerts"):
        assert section in text
    assert "  " + format_alert(saved["latest_alerts"][0]) in text
    assert format_alert(saved["latest_alerts"][0]) == (
        "[HIGH] 2026-11-08T11:30:00Z sid=14005 10.0.0.5:40010 -> 192.168.1.20:22 "
        "TCP count=1 Admin panel access"
    )

    empty_text = to_text(generator.generate("2026-12-01T00:00:00Z", "2026-12-01T23:59:59Z"))
    assert "Total alerts: 0 | Total events: 0" in empty_text
    assert "(no data)" in empty_text

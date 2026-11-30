from analytics import classify_protocol, detect_anomalies, make_demo_packets, summarize_traffic


def test_protocol_classification():
    assert classify_protocol(53000, 53, "UDP") == "DNS"
    assert classify_protocol(53000, 443, "TCP") == "HTTPS/TLS"
    assert classify_protocol(80, 53000, "TCP") == "HTTP"
    assert classify_protocol(1234, 4321, "TCP") == "TCP"
    assert classify_protocol(None, None, "ICMP") == "ICMP"


def test_demo_data_and_metrics():
    data = make_demo_packets(count=80, seed=7)
    assert len(data) == 80
    assert {"timestamp", "source_ip", "destination_ip", "protocol", "length", "direction"}.issubset(data.columns)
    summary = summarize_traffic(data)
    assert summary["packets"] == 80
    assert summary["bytes"] > 0
    assert summary["upload"] + summary["download"] == summary["bytes"]


def test_anomaly_detector_returns_explanation():
    data = make_demo_packets(count=100, seed=19)
    alerts = detect_anomalies(data)
    assert alerts and all(isinstance(alert, str) and alert for alert in alerts)

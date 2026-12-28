from app import ioc, log_parser, mitre


def test_blindingcan_classification():
    cases = [
        ({"event_id": "7045", "message": "service svchost.exe -k netsvcs -p -s WmdmPmSp"}, "blindingcan_service"),
        ({"event_id": "11", "message": r"created C:\Users\x\AppData\Local\OpenAI\wininet.dll"}, "dll_sideloading"),
        ({"event_id": "1", "message": "ChromElevator app_bound_encrypted_key"}, "browser_credential_theft"),
        ({"event_id": "7", "message": r"loaded C:\Intel\npu.dll"}, "keylogger_plugin"),
    ]
    for raw, expected in cases:
        assert log_parser._classify(raw) == expected


def test_blindingcan_mitre():
    assert mitre.techniques_for_event_type("dll_sideloading") == ["T1574.002"]
    assert "T1555.003" in mitre.techniques_for_event_type("browser_credential_theft")
    assert "T1543.003" in mitre.techniques_for_event_type("blindingcan_service")


def test_blindingcan_ioc_file():
    r = ioc.analyze(r"C:\Users\x\AppData\Local\DnsCache\sspicli.dll", "file")
    assert r["verdict"] == "Known Malicious" and r["risk_score"] >= 90
    r2 = ioc.analyze(r"C:\Windows\System32\wininet.dll", "file")
    assert r2["risk_score"] < 70

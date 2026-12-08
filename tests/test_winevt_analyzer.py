import sys

import pytest

from analyzer import LogAnalyzer, WinEvtAnalyzer, load
from analyzer import winevt_analyzer
from analyzer.winevt_analyzer import event_xml_to_row, notable_meaning

NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def event_xml(provider="Service Control Manager", event_id=7031, level=2,
              keywords="0x8080000000000000", time="2026-11-11T10:52:23.1234567Z",
              data='<Data Name="param1">Spooler</Data><Data Name="param2">1</Data>',
              record_id=1, channel="System"):
    return (
        f'<?xml version="1.0" encoding="utf-8"?><Event {NS}><System>'
        f'<Provider Name="{provider}"/><EventID>{event_id}</EventID><Level>{level}</Level>'
        f'<Task>0</Task><Opcode>0</Opcode><Keywords>{keywords}</Keywords>'
        f'<TimeCreated SystemTime="{time}"/><EventRecordID>{record_id}</EventRecordID>'
        f'<Execution ProcessID="672" ThreadID="700"/><Channel>{channel}</Channel>'
        f'<Computer>host1</Computer><Security UserID="S-1-5-18"/></System>'
        f'<EventData>{data}</EventData></Event>'
    )


EVENTS = [
    event_xml(),                                                         # service crash, Error
    event_xml(provider="Microsoft-Windows-Kernel-Power", event_id=41, level=1, record_id=2,
              time="2026-11-11T10:55:00Z",
              data='<Data Name="BugcheckCode">0</Data>'),                # unexpected reboot, Critical
    event_xml(provider="Microsoft-Windows-Security-Auditing", event_id=4625, level=0,
              keywords="0x8010000000000000", record_id=3, channel="Security",
              time="2026-11-11T10:56:00Z",
              data='<Data Name="TargetUserName">bob</Data><Data Name="ProcessName">'
                   'C:\\Windows\\System32\\svchost.exe</Data>'),         # audit failure
    event_xml(provider="Microsoft-Windows-Security-Auditing", event_id=4624, level=0,
              keywords="0x8020000000000000", record_id=4, channel="Security",
              time="2026-11-11T10:57:00Z", data='<Data Name="TargetUserName">alice</Data>'),
    event_xml(provider="EventLog", event_id=6013, level=4, record_id=5, time="2026-11-11T11:00:00Z",
              data="<Data>86400</Data><Data>60</Data>"),                  # unnamed Data, Information
]


def test_row_mapping():
    r = event_xml_to_row(EVENTS[0])
    assert r["process_name"] == r["provider"] == "Service Control Manager"
    assert r["operation"] == "7031" and r["event_id"] == 7031
    assert r["level"] == "Error"
    assert r["pid"] == 672 and r["tid"] == 700
    assert r["channel"] == "System" and r["computer"] == "host1" and r["user_sid"] == "S-1-5-18"
    assert r["_ts"].isoformat() == "2026-11-11T10:52:23.123456"   # 7 digits trimmed, naive UTC
    assert r["event_data"] == {"param1": "Spooler", "param2": "1"}
    assert r["path"] == "Spooler"
    assert r["detail"] == "param1=Spooler; param2=1"
    assert r["result"] == "" and r["duration"] is None


def test_audit_keywords_and_unnamed_data():
    fail, ok, unnamed = (event_xml_to_row(x) for x in EVENTS[2:5])
    assert fail["result"] == "Audit Failure" and fail["level"] == "Information"
    assert fail["path"] == "C:\\Windows\\System32\\svchost.exe"
    assert ok["result"] == "Audit Success"
    assert unnamed["event_data"] == {"param1": "86400", "param2": "60"}


def test_user_data_is_flattened():
    xml = event_xml(data="").replace(
        "<EventData></EventData>",
        "<UserData><LogFileCleared><SubjectUserName>admin</SubjectUserName></LogFileCleared></UserData>")
    assert event_xml_to_row(xml)["event_data"] == {"SubjectUserName": "admin"}


def test_bad_xml_is_skipped():
    assert event_xml_to_row("<not xml") is None
    assert event_xml_to_row(f"<Event {NS}/>") is None


@pytest.mark.parametrize("row, expected", [
    ({"level": "Critical"}, True),
    ({"level": "Error"}, True),
    ({"level": "Warning"}, False),
    ({"level": "Information", "result": "Audit Failure"}, True),
    ({"level": "Information", "result": "Audit Success"}, False),
    ({"level": "Information", "result": ""}, False),
])
def test_is_failure_on_winevt_levels(row, expected):
    assert LogAnalyzer.is_failure(row) is expected


@pytest.fixture
def fake_evtx(monkeypatch, tmp_path):
    """An .evtx path whose records come from EVENTS (no real file parsing)."""
    monkeypatch.setattr(winevt_analyzer, "_read_evtx_file", lambda path: ((x, None) for x in EVENTS))
    path = tmp_path / "System.evtx"
    path.write_bytes(b"")
    return str(path)


def test_analyzer_methods(fake_evtx):
    a = WinEvtAnalyzer(fake_evtx)
    assert len(a) == 5
    assert [r["event_id"] for r in a.errors()] == [7031, 41, 4625]
    assert a.first_error()["event_id"] == 7031
    hits = {h["event_id"]: h for h in a.notable_events()}
    assert set(hits) == {7031, 41, 4625}
    assert hits[41]["meaning"].startswith("Rebooted")
    assert a.summary_stats()["levels"]["Information"] == 3
    assert a.to_dataframe().shape[0] == 5


def test_max_events(fake_evtx):
    assert len(WinEvtAnalyzer(fake_evtx, max_events=2)) == 2


def test_load_picks_winevt_analyzer(fake_evtx):
    assert isinstance(load(fake_evtx), WinEvtAnalyzer)


def test_needs_exactly_one_source():
    with pytest.raises(ValueError):
        WinEvtAnalyzer()
    with pytest.raises(ValueError):
        WinEvtAnalyzer("x.evtx", channel="System")


def test_query_needs_windows_backend(fake_evtx):
    with pytest.raises(ValueError):
        WinEvtAnalyzer(fake_evtx, query="*[System[Level<=3]]")


@pytest.mark.skipif(sys.platform == "win32", reason="checks the non-Windows error")
def test_live_channel_off_windows():
    with pytest.raises(RuntimeError):
        WinEvtAnalyzer.from_channel("System")


def test_cli_evtx(fake_evtx, capsys):
    from analyzer.cli import main
    main([fake_evtx, "--errors", "--notable"])
    out = capsys.readouterr().out
    assert "Service Control Manager | 7031 | param1=Spooler" in out
    assert "Microsoft-Windows-Kernel-Power 41: Rebooted" in out


def test_notable_meaning_matches_provider():
    assert notable_meaning("Microsoft-Windows-Kernel-Power", 41)
    assert notable_meaning("SomethingElse", 41) is None

"""
WinEvtAnalyzer: Windows Event Log records normalized for LogAnalyzer.

Two sources:

* .evtx files, on any OS, through the `evtx` package (Rust parser, fast).
* Live channels (System, Application, Security, ...) on Windows, through
  pywin32's `win32evtlog`. This path can also render the event message text.

Both sources produce the same event XML, so one parser (`event_xml_to_row`)
turns every record into a row. Like procmon_parser for PML, the backends are
imported lazily: importing this module needs neither package.

Row mapping (so every LogAnalyzer method works unchanged):

    time / _ts     TimeCreated (UTC, naive datetime in _ts)
    process_name   Provider name ("Source" in Event Viewer)
    pid, tid       Execution ProcessID / ThreadID
    operation      Event ID, as a string
    level          Critical / Error / Warning / Information / Verbose
    result         "Audit Success" / "Audit Failure" for audit events, else ""
    path           The object the event is about (see WINEVT_PATH_FIELDS)
    detail         Rendered message (live/rendered) or "Name=Value; ..." from EventData
    duration       None

Extra fields: event_id (int), record_id, channel, computer, provider, task,
opcode, keywords, user_sid, event_data (dict).
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime
from typing import Iterator

from util.const import (
    WINEVT_AUDIT_FAILURE,
    WINEVT_AUDIT_SUCCESS,
    WINEVT_LEVELS,
    WINEVT_NOTABLE,
    WINEVT_PATH_FIELDS,
)

from .log_analyzer import LogAnalyzer


class WinEvtAnalyzer(LogAnalyzer):
    """Analyze Windows Event Log records from an .evtx file or a live channel.

        WinEvtAnalyzer("System.evtx")
        WinEvtAnalyzer(channel="System", query="*[System[Level<=3]]")   # Windows only
        WinEvtAnalyzer("System.evtx", render_messages=True)             # Windows only

    Args:
        evtx_path: path to an .evtx file. Give this or `channel`.
        channel: live channel name, e.g. "System" or
            "Microsoft-Windows-PowerShell/Operational". Needs Windows and pywin32.
        query: XPath filter, as in Event Viewer's "Filter Current Log > XML".
            Applied by Windows, so only with `channel` or `render_messages=True`.
        max_events: stop after this many records.
        newest_first: read newest records first (live/rendered only); with
            max_events this gives "the last N events".
        render_messages: format the full message text with the provider's
            message DLLs (Windows only; always on for `channel`).
    """

    def __init__(self, evtx_path: str | None = None, *, channel: str | None = None,
                 query: str = "*", max_events: int | None = None,
                 newest_first: bool = False, render_messages: bool | None = None):
        super().__init__()
        self.evtx_path = evtx_path
        self.channel = channel
        records: Iterator[tuple[str, str | None]]
        # Each branch tests the argument it uses for None, so a type checker
        # sees a plain `str` in every call below.
        if channel is not None:
            if evtx_path is not None:
                raise ValueError("give exactly one of evtx_path or channel")
            records = _read_windows(channel, is_file=False, query=query, newest_first=newest_first,
                                    render_messages=render_messages is not False)
        elif evtx_path is None:
            raise ValueError("give exactly one of evtx_path or channel")
        elif render_messages:
            records = _read_windows(evtx_path, is_file=True, query=query, newest_first=newest_first,
                                    render_messages=True)
        else:
            if query != "*":
                raise ValueError("query needs Windows: pass render_messages=True or use channel=")
            records = _read_evtx_file(evtx_path)
        for xml_text, message in records:
            if max_events is not None and len(self.rows) >= max_events:
                break
            row = event_xml_to_row(xml_text)
            if row is None:
                continue
            if message:
                row["detail"] = message
            self.rows.append(row)

    @classmethod
    def from_channel(cls, channel: str, query: str = "*", max_events: int | None = None,
                     newest_first: bool = True) -> "WinEvtAnalyzer":
        """Read a live channel (Windows only). Newest first by default."""
        return cls(channel=channel, query=query, max_events=max_events, newest_first=newest_first)

    # ---- winevt-specific helpers ------------------------------------------

    def by_event(self, n: int = 20, rows=None):
        """Most frequent (provider, event id, level) triples."""
        return self.count_by("process_name", "operation", "level", rows=rows, n=n)

    def notable_events(self, rows=None) -> list[dict]:
        """Well-known culprit/bottleneck events (crashes, hangs, unexpected
        reboots, service failures, disk timeouts, low memory, slow boot, ...),
        most frequent first. See WINEVT_NOTABLE in util/const.py."""
        found: dict[tuple[str, int | None], dict] = {}
        for r in self._rows(rows):
            meaning = notable_meaning(r.get("provider", ""), r.get("event_id"))
            if not meaning:
                continue
            key = (r.get("provider", ""), r.get("event_id"))
            hit = found.setdefault(key, {"provider": key[0], "event_id": key[1], "meaning": meaning,
                                         "count": 0, "first": None, "last": None, "sample": r})
            hit["count"] += 1
            ts = r.get("_ts")
            if ts:
                hit["first"] = ts if hit["first"] is None else min(hit["first"], ts)
                hit["last"] = ts if hit["last"] is None else max(hit["last"], ts)
        return sorted(found.values(), key=lambda h: -h["count"])

    def summary_stats(self) -> dict:
        levels = Counter(r["level"] for r in self.rows)
        return {
            "total_events": len(self.rows),
            "channels": Counter(r["channel"] for r in self.rows).most_common(),
            "levels": dict(levels.most_common()),
            "top_providers": self.top_n("process_name", 10),
            "top_events": self.by_event(10),
        }

    def print_summary(self):
        """Print counts, then the notable events."""
        stats = self.summary_stats()
        
        # Section header helper
        line = "=" * 70
        
        print(line)
        print("WINDOWS EVENT LOG SUMMARY")
        print(line)
        print(f"Total Events: {stats['total_events']}")
        
        time_span = self.time_range()
        if time_span:
            print(f"Time range (UTC): {time_span[0]} -> {time_span[1]}  (span {time_span[2]})")
        
        print(f"Channels: {
            ', '.join(f'{c} ({n})' 
            for c, n in stats['channels'])
        }")
        print(f"Levels: {
            ', '.join(f'{k} {v}' 
            for k, v in stats['levels'].items())
        }")
        print("\nTop 10 Providers:")
        for provider, count in stats["top_providers"]:
            print(f"  {count:>7}  {provider}")
        print("\nTop 10 Events (provider, id, level):")
        for (provider, event_id, level), count in stats["top_events"]:
            print(f"  {count:>7}  {provider} {event_id} {level}")
        
        # Noteble event section 
        notable = self.notable_events()
        if notable:
            print("\nNotable events:")
            for hit in notable[:15]:
                print(f"  {hit['count']:>7}  {hit['provider']} {hit['event_id']}: {hit['meaning']}"
                      f"  (last {hit['last']})")
        print(line)


def print_winevt_rows(rows, limit=20):
    for r in rows[:limit]:
        print(f"{r.get('time', '')} | {r.get('level', '')} | {r.get('process_name', '')} | "
              f"{r.get('operation', '')} | {str(r.get('detail', '')).replace(chr(10), ' ')[:90]}")
    if len(rows) > limit:
        print(f"... {len(rows) - limit} more")


def notable_meaning(provider: str, event_id) -> str | None:
    """Meaning of a well-known event, or None.
        Arguments:
            provider: str - Event provider str
            event_id - Event ID 
    """
    p = str(provider).lower()
    for (needle, eid), meaning in WINEVT_NOTABLE.items():
        if eid == event_id and needle in p:
            return meaning
    return None


# ---- XML -> row ------------------------------------------------------------

_NS = re.compile(r"^\{[^}]*\}")


def _local(tag: str) -> str:
    return _NS.sub("", tag)


def _child(parent, name: str):
    if parent is None:
        return None
    for c in parent:
        if _local(c.tag) == name:
            return c
    return None


def _text(parent, name: str) -> str:
    c = _child(parent, name)
    return (c.text or "").strip() if c is not None and c.text else ""


def _int(value, default=None):
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return default


def _parse_system_time(value: str) -> datetime | None:
    """'2016-07-08T18:12:51.6816408Z' -> naive UTC datetime (7 digits trimmed to 6)."""
    if not value:
        return None
    s = re.sub(r"(\.\d{6})\d+", r"\1", value.strip()).rstrip("Z")
    s = re.sub(r"[+-]\d\d:\d\d$", "", s)
    try:
        return datetime.fromisoformat(s.replace(" ", "T"))
    except ValueError:
        return None


def _event_data(event) -> dict[str, str]:
    """<EventData>/<UserData> as a flat dict. Unnamed <Data> become param1, param2, ..."""
    data: dict[str, str] = {}
    ed = _child(event, "EventData")
    if ed is not None:
        unnamed = 0
        for d in ed:
            tag = _local(d.tag)
            if tag == "Data":
                name = d.get("Name")
                if not name:
                    unnamed += 1
                    name = f"param{unnamed}"
                data[name] = (d.text or "").strip()
            elif tag == "Binary" and d.text:
                data["Binary"] = d.text.strip()
    ud = _child(event, "UserData")
    if ud is not None:
        for leaf in ud.iter():
            if len(leaf) == 0 and leaf is not ud:
                data.setdefault(_local(leaf.tag), (leaf.text or "").strip())
    return data


def event_xml_to_row(xml_text: str) -> dict | None:
    """Turn one event's XML (as rendered by Windows or the evtx parser) into a row."""
    try:
        event = ET.fromstring(xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text)
    except ET.ParseError:
        return None
    system = _child(event, "System")
    if system is None:
        return None
    provider_el = _child(system, "Provider")
    provider = ""
    if provider_el is not None:
        provider = provider_el.get("Name") or provider_el.get("EventSourceName") or ""
    event_id = _int(_text(system, "EventID"))
    level_num = _int(_text(system, "Level"), 0)
    keywords = _int(_text(system, "Keywords"), 0) or 0
    time_el = _child(system, "TimeCreated")
    ts = _parse_system_time(time_el.get("SystemTime", "") if time_el is not None else "")
    execution = _child(system, "Execution")
    security = _child(system, "Security")
    data = _event_data(event)

    if keywords & WINEVT_AUDIT_FAILURE:
        result = "Audit Failure"
    elif keywords & WINEVT_AUDIT_SUCCESS:
        result = "Audit Success"
    else:
        result = ""
    path = next((data[f] for f in WINEVT_PATH_FIELDS if data.get(f) not in (None, "", "-")), "")
    return {
        "time": ts.isoformat() if ts else "",
        "_ts": ts,
        "process_name": provider,
        "pid": _int(execution.get("ProcessID")) if execution is not None else None,
        "tid": _int(execution.get("ThreadID")) if execution is not None else None,
        "operation": str(event_id) if event_id is not None else "",
        "level": WINEVT_LEVELS.get(level_num, str(level_num)),
        "result": result,
        "path": path,
        "detail": "; ".join(f"{k}={v}" for k, v in data.items() if v not in ("", "-")),
        "duration": None,
        "event_id": event_id,
        "record_id": _int(_text(system, "EventRecordID")),
        "channel": _text(system, "Channel"),
        "computer": _text(system, "Computer"),
        "provider": provider,
        "task": _int(_text(system, "Task")),
        "opcode": _int(_text(system, "Opcode")),
        "keywords": f"0x{keywords:016x}",
        "user_sid": security.get("UserID", "") if security is not None else "",
        "event_data": data,
    }


# ---- backends ----------------------------------------------------------------

def _read_evtx_file(path: str) -> Iterator[tuple[str, str | None]]:
    """Yield (xml, None) per record of an .evtx file, on any OS."""
    try:
        from evtx import PyEvtxParser  # imported lazily: other formats need no evtx
    except ImportError as exc:
        raise ImportError("reading .evtx files needs the 'evtx' package: pip install evtx") from exc
    for record in PyEvtxParser(str(path)).records():
        yield record["data"], None


def _read_windows(source: str, *, is_file: bool, query: str, newest_first: bool,
                  render_messages: bool) -> Iterator[tuple[str, str | None]]:
    """Yield (xml, message) per record through the Windows Event Log API."""
    if sys.platform != "win32":
        raise RuntimeError("live channels and message rendering need Windows; "
                           "on other systems open an exported .evtx file instead")
    try:
        import win32evtlog  # pywin32, imported lazily
    except ImportError as exc:
        raise ImportError("reading live event logs needs pywin32: pip install pywin32") from exc

    flags = win32evtlog.EvtQueryFilePath if is_file else win32evtlog.EvtQueryChannelPath
    flags |= win32evtlog.EvtQueryReverseDirection if newest_first else win32evtlog.EvtQueryForwardDirection
    handle = win32evtlog.EvtQuery(source, flags, query or "*")
    publishers: dict[str, object] = {}
    while True:
        try:
            batch = win32evtlog.EvtNext(handle, 256)
        except Exception as exc:  # some pywin32 versions raise ERROR_NO_MORE_ITEMS (259) at the end
            if getattr(exc, "winerror", None) == 259:
                break
            raise
        if not batch:
            break
        for evt in batch:
            xml_text = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
            message = _format_message(win32evtlog, evt, xml_text, publishers) if render_messages else None
            yield xml_text, message


def _format_message(win32evtlog, evt, xml_text: str, publishers: dict) -> str | None:
    """Full message text from the provider's message DLL, or None if unavailable."""
    m = re.search(r'<Provider Name=["\']([^"\']+)', xml_text)
    if not m:
        return None
    name = m.group(1)
    if name not in publishers:
        try:
            publishers[name] = win32evtlog.EvtOpenPublisherMetadata(name)
        except Exception:
            publishers[name] = None
    meta = publishers[name]
    if meta is None:
        return None
    try:
        return win32evtlog.EvtFormatMessage(meta, evt, win32evtlog.EvtFormatMessageEvent).strip()
    except Exception:
        return None

    

from typing import Literal, NotRequired, TypeAlias, TypedDict

# --------------------------------------------------------------------------
# Constants / helpers
# --------------------------------------------------------------------------

# Common NTSTATUS codes seen in Procmon (decimal -> name)
NTSTATUS_NAMES = {
    0: "SUCCESS",
    259: "PENDING",
    0x80000005: "BUFFER OVERFLOW",
    0x80000006: "NO MORE FILES",
    0x8000001A: "NO MORE ENTRIES",
    0xC000000D: "INVALID PARAMETER",
    0xC0000011: "END OF FILE",
    0xC0000022: "ACCESS DENIED",
    0xC0000033: "OBJECT NAME INVALID",
    0xC0000034: "NAME NOT FOUND",
    0xC0000035: "NAME COLLISION",
    0xC000003A: "PATH NOT FOUND",
    0xC0000043: "SHARING VIOLATION",
    0xC00000BA: "FILE IS A DIRECTORY",
    0xC00000BE: "BAD NETWORK PATH",
    0xC0000120: "CANCELLED",
    0xC0000275: "NOT A REPARSE POINT",
}

# Statuses that are normal noise in Procmon traces (not real problems)
BENIGN_STATUSES = {
    0, 259, 0x80000005, 0x80000006, 0x8000001A, 0xC0000011, 0xC0000275,
    0xC0000035,
}

SUCCESS_WORDS = {"success", "ok", 
                 "0", "pass", "passed", "true", "200", "info",
                 "information", "debug", "trace", "notice", "audit success", ""}
ERROR_WORDS = {"error", "err", "fatal", "critical", "crit", "fail", "failed",
               "failure", "exception", "severe", "alert", "emerg", "false",
               "audit failure"}
WARN_WORDS = {"warn", "warning"}

# --------------------------------------------------------------------------
# Windows Event Log (winevt)
# --------------------------------------------------------------------------

# <Level> value -> name shown by Event Viewer (0 = LogAlways, shown as Information)
WINEVT_LEVELS = {0: "Information", 1: "Critical", 2: "Error", 3: "Warning",
                 4: "Information", 5: "Verbose"}

# <Keywords> bits that mark Security audit results
WINEVT_AUDIT_SUCCESS = 0x0020000000000000
WINEVT_AUDIT_FAILURE = 0x0010000000000000

# EventData names whose value is the most useful "path" (object the event is about),
# tried in order. Events without any of them get an empty path.
WINEVT_PATH_FIELDS = (
    "TargetFilename", "ObjectName", "TargetObject", "ImagePath", "Image", "NewProcessName",
    "ProcessName", "ServiceName", "FileName", "Path", "AppName", "Application", "QueryName",
    "DestinationHostname", "ShareName", "param1",
)

# Well-known events that usually point at a culprit or bottleneck.
# (provider substring, lower-case; event id) -> meaning. An empty provider matches any.
WINEVT_NOTABLE: dict[tuple[str, int], str] = {
    ("kernel-power", 41): "Rebooted without a clean shutdown (crash, hang or power loss)",
    ("eventlog", 6008): "Previous system shutdown was unexpected",
    ("wer-systemerrorreporting", 1001): "Bugcheck (blue screen)",
    ("bugcheck", 1001): "Bugcheck (blue screen)",
    ("whea-logger", 1): "Hardware error corrected (WHEA)",
    ("whea-logger", 18): "Fatal hardware error (WHEA)",
    ("whea-logger", 19): "Corrected hardware error (WHEA)",
    ("service control manager", 7000): "Service failed to start",
    ("service control manager", 7009): "Service start timed out",
    ("service control manager", 7011): "Service did not respond in time (hang)",
    ("service control manager", 7022): "Service hung on starting",
    ("service control manager", 7023): "Service terminated with an error",
    ("service control manager", 7024): "Service terminated with a service-specific error",
    ("service control manager", 7031): "Service terminated unexpectedly",
    ("service control manager", 7034): "Service terminated unexpectedly",
    ("application error", 1000): "Application crash",
    ("application hang", 1002): "Application hang",
    ("windows error reporting", 1001): "Windows Error Reporting bucket (crash/hang report)",
    (".net runtime", 1026): ".NET unhandled exception",
    ("disk", 7): "Bad block on disk",
    ("disk", 11): "Disk controller error",
    ("disk", 51): "Disk paging/IO error",
    ("disk", 153): "Disk IO retried (storage latency)",
    ("storport", 129): "Storage reset after IO timeout",
    ("ntfs", 55): "NTFS file system corruption",
    ("ntfs", 98): "NTFS volume needs repair",
    ("resource-exhaustion-detector", 2004): "Low virtual memory (resource exhaustion)",
    ("srv", 2019): "Nonpaged pool exhausted",
    ("srv", 2020): "Paged pool exhausted",
    ("diagnostics-performance", 100): "Boot performance (BootTime in ms)",
    ("diagnostics-performance", 101): "Application slowed boot",
    ("diagnostics-performance", 102): "Driver slowed boot",
    ("diagnostics-performance", 103): "Service slowed boot",
    ("diagnostics-performance", 200): "Shutdown performance",
    ("diagnostics-performance", 203): "Service slowed shutdown",
    ("security-auditing", 4625): "Failed logon",
    ("security-auditing", 4740): "Account locked out",
    ("security-auditing", 4771): "Kerberos pre-authentication failed",
    ("security-auditing", 1102): "Audit log cleared",
    ("eventlog", 1102): "Audit log cleared",
    ("time-service", 36): "Time not synchronized",
    ("dns client events", 1014): "DNS name resolution timed out",
    ("netlogon", 5719): "No domain controller available",
    ("grouppolicy", 1129): "Group Policy failed: no network connectivity to a DC",
    ("dcom", 10010): "DCOM server did not register in time",
}

# Canonical column -> header aliases (lower-case) used to auto-map CSVs
COLUMN_ALIASES = {
    "time": [
        "time", 
        "time of day", 
        "timestamp", 
        "datetime", "date", "@timestamp",
             "date/time", "eventtime", "timecreated", "time_created", "logtime", "Date And Time"
    ],
    "process_name": ["process name", "process_name", "process", "image", "app",
                     "application", "service", "source", "provider", "providername"],
    "pid": ["pid", "process id", "process_id", "processid"],
    "operation": ["operation", "event", "action", "eventname", "event_name", "op",
                  "event id", "eventid"],
    "path": ["path", "file", "filename", "target", "resource", "url", "uri", "key"],
    "result": ["result", "status", "outcome", "status_code", "statuscode", "response"],
    "level": ["level", "severity", "loglevel", "log_level", "levelname", "type", "Event Level"],
    "detail": ["detail", "details", "message", "msg", "description", "text"],
    "duration": [
        "duration", 
        "elapsed", "latency", "time_ms", "duration_ms",
                 "response_time", "responsetime", "took"],
}

TIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S.%f", 
    "%Y-%m-%d %H:%M:%S", 
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S", 
    "%Y-%m-%dT%H:%M:%S.%fZ", 
    "%Y-%m-%dT%H:%M:%SZ",
    "%m/%d/%Y %H:%M:%S", 
    "%m/%d/%Y %I:%M:%S %p", 
    "%m/%d/%Y %I:%M:%S.%f %p",
    "%d/%m/%Y %H:%M:%S", 
    "%I:%M:%S.%f %p", 
    "%I:%M:%S %p", 
    "%H:%M:%S.%f",
    "%H:%M:%S", 
    "%b %d %H:%M:%S",
]

CATEGORY_PATH: dict[str, list[str]] = {
    "SharePoint-uls": ["Process", "Area", "Category" ], 
    "Winevt-csv": ["Source", "Task Category"]
}

SEVERITY_PATH: dict[str, list[str]] = {
    "SharePoint-uls": ["Level" ], 
    "Winevt-csv": ["Level"]
}

BOMS = {
    b"\xef\xbb\xbf": "utf-8-sig",
    b"\xff\xfe\x00\x00": "utf-32",
    b"\x00\x00\xfe\xff": "utf-32",
    b"\xff\xfe": "utf-16",
    b"\xfe\xff": "utf-16",
}




# Type Alias for constraint certain log analysis process
NumStrValue: TypeAlias = int | float | str

DEFAULT_FILE_ENCODING = "utf-8"

def line_sep(length: int, title: str = ""):
    return "#" * (length >> 1) + title + "#" * (length >> 1)


class PlotConfig(TypedDict):
    encoding: Literal["utf-8", "utf-16"] 
    datecol: NotRequired[str| list[str]] 
   
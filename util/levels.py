"""Event level -> colour map, shared by all plots."""
from __future__ import annotations

from matplotlib import colormaps
from matplotlib.colors import to_hex

# Severity order (low -> high) and default colours.
LEVEL_ORDER = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
DEFAULT_COLORS = {
    "DEBUG": "#9e9e9e",     # grey
    "INFO": "#1f77b4",      # blue
    "WARNING": "#ff9800",   # orange
    "ERROR": "#e53935",     # red
    "CRITICAL": "#7b1fa2",  # purple
}
ALIASES = {"WARN": "WARNING", "ERR": "ERROR", "FATAL": "CRITICAL", "CRIT": "CRITICAL", "TRACE": "DEBUG"}


def normalize(level: object) -> str:
    """Upper-case a level name and map common aliases (warn -> WARNING)."""
    name = str(level).strip().upper()
    return ALIASES.get(name, name)


def parse_overrides(spec: str | None) -> dict[str, str]:
    """Parse 'INFO=green,ERROR=#ff0000' into a dict."""
    out: dict[str, str] = {}
    if not spec:
        return out
    for part in spec.split(","):
        if "=" not in part:
            raise ValueError(f"bad --colors entry '{part}', expected LEVEL=COLOR")
        k, v = part.split("=", 1)
        out[normalize(k)] = v.strip()
    return out


def build_color_map(levels, overrides: dict[str, str] | None = None) -> dict[str, str]:
    """
       Colour for every level present.
       Unknown levels get unused tab10 colours."""
    cmap = {**DEFAULT_COLORS, **(overrides or {})}
    used = {to_hex(c) for lv, c in cmap.items() if lv in levels}
    # tab10 green, brown, pink, olive, cyan first: they differ from the defaults
    spare = [to_hex(colormaps["tab10"](i)) for i in (2, 5, 6, 8, 9, 0, 1, 3, 4, 7)]
    spare = [c for c in spare if c not in used] or spare
    i = 0
    for lv in levels:
        if lv not in cmap:
            cmap[lv] = spare[i % len(spare)]
            i += 1
    return {lv: cmap[lv] for lv in levels}


def sort_levels(levels) -> list[str]:
    """Known levels in severity order, then unknown ones alphabetically."""
    known = [lv for lv in LEVEL_ORDER if lv in levels]
    extra = sorted(lv for lv in levels if lv not in LEVEL_ORDER)
    return known + extra

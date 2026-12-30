"""Colori ANSI e formattazione dell'output (zero dipendenze)."""

from __future__ import annotations

import os
import re
import sys
from typing import Iterable, Sequence

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_CODES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
    "underline": "4",
}

_color = False


def detect_color(no_color: bool = False) -> bool:
    """True se conviene usare i colori (TTY, NO_COLOR assente, TERM valido)."""
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "") in ("dumb", ""):
        return False
    return sys.stdout.isatty()


def set_color(enabled: bool) -> None:
    global _color
    _color = bool(enabled)


def color_enabled() -> bool:
    return _color


def style(text: object, *names: str) -> str:
    """Applica uno o più stili ANSI al testo (no-op se i colori sono spenti)."""
    s = str(text)
    if not _color or not names:
        return s
    prefix = "".join(f"\x1b[{_CODES[n]}m" for n in names if n in _CODES)
    if not prefix:
        return s
    return f"{prefix}{s}\x1b[0m"


def bold(text: object) -> str:
    return style(text, "bold")


def dim(text: object) -> str:
    return style(text, "dim")


def red(text: object) -> str:
    return style(text, "red")


def green(text: object) -> str:
    return style(text, "green")


def yellow(text: object) -> str:
    return style(text, "yellow")


def magenta(text: object) -> str:
    return style(text, "magenta")


def cyan(text: object) -> str:
    return style(text, "cyan")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def vlen(text: str) -> int:
    """Lunghezza visibile di una stringa (ignora i codici ANSI)."""
    return len(strip_ansi(text))


def _pad(text: str, width: int, align: str = "left") -> str:
    gap = " " * max(0, width - vlen(text))
    return gap + text if align == "right" else text + gap


def header(title: str) -> str:
    """Titolo di sezione: riga in grassetto ciano con sottolineatura."""
    return bold(cyan(title))


def subhead(title: str) -> str:
    return bold(title)


def kv(pairs: Sequence[tuple[str, str]], indent: str = "  ", gap: str = "  ") -> str:
    """Coppie chiave/valore allineate; i valori possono contenere ANSI."""
    if not pairs:
        return ""
    width = max(vlen(k) for k, _ in pairs)
    lines = []
    for key, value in pairs:
        lines.append(f"{indent}{bold(_pad(key, width))}{gap}{value}")
    return "\n".join(lines)


def table(
    headers: Sequence[str],
    rows: Iterable[Sequence[str]],
    aligns: Sequence[str] | None = None,
) -> str:
    """Tabella testuale con intestazione; le celle possono contenere ANSI."""
    rows = [[str(c) for c in row] for row in rows]
    ncols = len(headers)
    aligns = list(aligns) if aligns else ["left"] * ncols
    widths = [vlen(str(h)) for h in headers]
    for row in rows:
        for i, cell in enumerate(row[:ncols]):
            widths[i] = max(widths[i], vlen(cell))

    def fmt(cells: Sequence[str]) -> str:
        out = []
        for i, cell in enumerate(cells):
            out.append(_pad(cell, widths[i], aligns[i] if i < len(aligns) else "left"))
        return "  ".join(out).rstrip()

    head = fmt([bold(cyan(str(h))) for h in headers])
    rule = dim("  ".join("─" * w for w in widths))
    lines = [head, rule]
    lines.extend(fmt(row) for row in rows)
    return "\n".join(lines)


def human_size(n: int) -> str:
    """Dimensione leggibile, es. '1.5 MiB'."""
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def error(message: str) -> None:
    print(f"{red(bold('revkit: errore:'))} {message}", file=sys.stderr)


def hint(message: str) -> None:
    print(f"{dim('suggerimento:')} {message}", file=sys.stderr)


def note(message: str) -> None:
    """Messaggio informativo su stderr (non inquina lo stdout pipelineabile)."""
    print(f"{dim('revkit:')} {message}", file=sys.stderr)

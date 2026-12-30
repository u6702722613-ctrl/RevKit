"""Comando `revkit strings`: estrazione stringhe con offset."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from .. import runner, ui
from ..errors import RevkitError
from . import common

NAME = "strings"
HELP = "estrazione di stringhe stampabili con offset (comando strings o fallback integrato)"
DESCRIPTION = """Estrae le sequenze di caratteri stampabili con il loro offset in hex.
Usa il comando `strings` se disponibile, altrimenti un scanner integrato in Python.
Con --grep mostra solo le stringhe che contengono il testo indicato, evidenziandolo.

Esempi:
  revkit strings ./programma --min-len 6
  revkit strings ./programma --grep flag
  revkit strings ./programma --grep CTF --case-sensitive --limit 10
"""

_EXTERNAL_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s(.*)$")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file da analizzare")
    parser.add_argument("-n", "--min-len", type=int, default=4, metavar="N", help="lunghezza minima (default 4)")
    parser.add_argument("--grep", metavar="TEXT", help="mostra solo le stringhe che contengono TEXT")
    parser.add_argument("--case-sensitive", action="store_true", help="--grep distingue maiuscole/minuscole")
    parser.add_argument("--limit", type=int, default=0, metavar="N", help="mostra al massimo N stringhe (0 = tutte)")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def _scan_external(path: Path, min_len: int) -> list[tuple[int, str]] | None:
    tool = runner.which("strings")
    if not tool:
        return None
    try:
        proc = runner.run(
            [tool, "-a", "-t", "x", "-n", str(min_len), "--", str(path.resolve())],
            timeout=180,
        )
    except RevkitError:
        return None
    found: list[tuple[int, str]] = []
    for line in proc.stdout.splitlines():
        match = _EXTERNAL_RE.match(line)
        if match:
            found.append((int(match.group(1), 16), match.group(2)))
    return found


def _scan_python(data: bytes, min_len: int) -> list[tuple[int, str]]:
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    return [(m.start(), m.group().decode("ascii", "replace")) for m in pattern.finditer(data)]


def collect_strings(
    path: Path,
    min_len: int = 4,
    grep: str | None = None,
    case_sensitive: bool = False,
) -> list[dict]:
    """Ritorna [{'offset': int, 'string': str}, ...] filtrando su grep se indicato."""
    found = _scan_external(path, min_len)
    if found is None:
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise RevkitError(f"impossibile leggere {path}: {exc}") from exc
        found = _scan_python(data, min_len)

    if grep:
        if case_sensitive:
            found = [(off, text) for off, text in found if grep in text]
        else:
            needle = grep.lower()
            found = [(off, text) for off, text in found if needle in text.lower()]

    return [{"offset": off, "string": text} for off, text in found]


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    if args.min_len < 1:
        raise RevkitError("--min-len deve essere almeno 1")
    if args.limit < 0:
        raise RevkitError("--limit non può essere negativo")

    results = collect_strings(path, args.min_len, args.grep, args.case_sensitive)
    total = len(results)
    shown = results[: args.limit] if args.limit and args.limit > 0 else results

    if args.json:
        common.emit_json({"file": str(path), "count": total, "strings": shown})
        return 0

    if not shown:
        print(ui.dim("nessuna stringa trovata"))
        return 0

    highlight_re = None
    if args.grep:
        flags = 0 if args.case_sensitive else re.IGNORECASE
        highlight_re = re.compile(re.escape(args.grep), flags)

    width = max(6, len(f"{max(item['offset'] for item in shown):x}"))
    for item in shown:
        text = item["string"]
        if highlight_re is not None:
            text = highlight_re.sub(lambda m: ui.bold(ui.yellow(m.group(0))), text)
        off_text = f"{item['offset']:0{width}x}"
        print(f"  {ui.cyan(off_text)}  {text}")

    if len(shown) < total:
        ui.note(f"mostrate {len(shown)} di {total} stringhe")
    return 0

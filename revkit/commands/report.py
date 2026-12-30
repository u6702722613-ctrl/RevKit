"""Comando `revkit report`: report completo in Markdown o JSON."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__, ui
from ..elf import ELF
from . import common, imports, info, sections, segments, strings, symbols

NAME = "report"
HELP = "report completo dell'analisi in Markdown o JSON"
DESCRIPTION = """Genera un report di analisi completo del binario: panoramica, header ELF,
mitigazioni di sicurezza, librerie richieste, sezioni, segmenti e import.
In formato Markdown (default) oppure JSON (--json). Senza -o stampa su stdout.

Esempi:
  revkit report ./programma -o report.md
  revkit report ./programma --json -o report.json
  revkit report ./programma --with-strings --with-symbols -o report.md
"""

MAX_REPORT_ITEMS = 200


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("-o", "--output", metavar="FILE", help="file di destinazione (default: stdout)")
    parser.add_argument("--json", action="store_true", help="formato JSON invece di Markdown")
    parser.add_argument(
        "--with-strings",
        action="store_true",
        help=f"includi le stringhe (min 6 caratteri, max {MAX_REPORT_ITEMS})",
    )
    parser.add_argument("--with-symbols", action="store_true", help="includi i simboli (max 200 nel Markdown)")


def build(path: Path, *, with_strings: bool = False, with_symbols: bool = False) -> dict:
    elf = common.load_elf(str(path))
    data = info.collect(elf, path)
    data["generated_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    data["revkit_version"] = __version__
    data["sections"] = sections.collect_sections(elf)
    data["segments"] = segments.collect_segments(elf)
    data["imports"] = imports.collect_imports(elf)
    if with_strings:
        data["strings"] = strings.collect_strings(path, min_len=6)[:MAX_REPORT_ITEMS]
    if with_symbols:
        source, items = symbols.collect_symbols(elf)
        data["symbols"] = {"source": source, "count": len(items), "items": items}
    return data


# --- rendering Markdown ------------------------------------------------------


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(c) for c in row) + " |")
    return lines


def _code(value: str) -> str:
    return "`" + str(value).replace("`", "'") + "`"


def _code_block(lines: list[str]) -> list[str]:
    content = "\n".join(lines)
    longest = 0
    for match in re.finditer(r"`+", content):
        longest = max(longest, len(match.group(0)))
    fence = "`" * max(3, longest + 1)
    return [f"{fence}text", content, fence]


def _relro_note(relro: str) -> str:
    return {
        "Full": "GOT in sola lettura dopo il caricamento (BIND_NOW)",
        "Partial": "solo una parte del GOT è protetta (PT_GNU_RELRO)",
        "No": "GOT scrivibile: nessun PT_GNU_RELRO",
    }.get(relro, "")


def render_markdown(data: dict) -> str:
    out: list[str] = []
    add = out.append

    add(f"# Report revkit — {_code(data['file'])}")
    add("")
    add(f"_Generato il {data['generated_utc']} da revkit {data['revkit_version']}._")
    add("")

    # Panoramica
    hashes = data["hashes"]
    add("## Panoramica")
    add("")
    overview = [
        ["File", _code(data["file"])],
        ["Dimensione", f"{ui.human_size(data['size'])} ({data['size']} byte)"],
        ["MD5", _code(hashes["md5"])],
        ["SHA-1", _code(hashes["sha1"])],
        ["SHA-256", _code(hashes["sha256"])],
        ["Tipo file", data["file_type"] or "—"],
    ]
    out.extend(_md_table(["Campo", "Valore"], overview))
    add("")

    # ELF
    elf = data["elf"]
    add("## ELF")
    add("")
    elf_rows = [
        ["Classe", elf["class"]],
        ["Endianness", elf["endian"]],
        ["Tipo", f"{elf['type']} ({elf['type_hint']})"],
        ["Architettura", elf["machine"]],
        ["Entry point", _code(elf["entry"])],
        ["Interprete", _code(elf["interp"]) if elf["interp"] else "—"],
        ["Stripped", "Sì" if elf["stripped"] else "No"],
        ["Statico", "Sì" if elf["static"] else "No"],
        ["Sezioni", str(elf["sections"])],
        ["Segmenti", str(elf["segments"])],
    ]
    if data.get("soname"):
        elf_rows.append(["SONAME", _code(data["soname"])])
    out.extend(_md_table(["Campo", "Valore"], elf_rows))
    add("")

    # Sicurezza
    add("## Sicurezza")
    add("")
    sec_rows = [[name, status, note] for name, status, _kind, note in common.security_rows(_security_of(data))]
    out.extend(_md_table(["Mitigazione", "Stato", "Note"], sec_rows))
    add("")

    # Librerie
    add("## Librerie richieste (NEEDED)")
    add("")
    if data["needed"]:
        for lib in data["needed"]:
            add(f"- {_code(lib)}")
    else:
        add("_Nessuna libreria richiesta (binario statico?)._")
    add("")

    # Sezioni
    add("## Sezioni")
    add("")
    if data["sections"]:
        sec_table = []
        for s in data["sections"]:
            ent = "—" if s["entropy"] is None else f"{s['entropy']:.2f}"
            sec_table.append(
                [
                    str(s["index"]),
                    _code(s["name"]) if s["name"] else "—",
                    s["type"],
                    _code(f"0x{s['address']:x}"),
                    _code(f"0x{s['offset']:x}"),
                    str(s["size"]),
                    s["flags"],
                    ent,
                ]
            )
        out.extend(
            _md_table(
                ["Nr", "Nome", "Tipo", "Indirizzo", "Offset", "Dimensione", "Flag", "Entropia"],
                sec_table,
            )
        )
    else:
        add("_Nessuna sezione (header di sezione assenti)._")
    add("")

    # Segmenti
    add("## Segmenti")
    add("")
    if data["segments"]:
        seg_table = []
        for s in data["segments"]:
            seg_table.append(
                [
                    s["type"],
                    _code(f"0x{s['offset']:x}"),
                    _code(f"0x{s['vaddr']:x}"),
                    str(s["filesz"]),
                    str(s["memsz"]),
                    s["flags"],
                    _code(f"0x{s['align']:x}"),
                ]
            )
        out.extend(_md_table(["Tipo", "Offset", "VAddr", "FileSz", "MemSz", "Flag", "Align"], seg_table))
    else:
        add("_Nessun segmento._")
    add("")

    # Import
    add(f"## Import ({len(data['imports'])})")
    add("")
    if data["imports"]:
        imp_rows = [[i["type"], i["bind"], _code(i["name"])] for i in data["imports"]]
        out.extend(_md_table(["Tipo", "Bind", "Nome"], imp_rows))
    else:
        add("_Nessun import._")
    add("")

    # Stringhe
    if "strings" in data:
        add("## Stringhe")
        add("")
        if data["strings"]:
            lines = [f"{s['offset']:08x}  {s['string']}" for s in data["strings"]]
            out.extend(_code_block(lines))
        else:
            add("_Nessuna stringa trovata._")
        add("")

    # Simboli
    if "symbols" in data:
        sym_info = data["symbols"]
        add(f"## Simboli ({sym_info['source']}, {sym_info['count']})")
        add("")
        if sym_info["items"]:
            shown = sym_info["items"][:MAX_REPORT_ITEMS]
            sym_rows = [
                [
                    _code(f"0x{s['value']:x}") if (s["defined"] or s["value"]) else "—",
                    s["type"],
                    s["bind"],
                    _code(s["name"]),
                ]
                for s in shown
            ]
            out.extend(_md_table(["Indirizzo", "Tipo", "Bind", "Nome"], sym_rows))
            if sym_info["count"] > len(shown):
                add("")
                add(f"_Mostrati {len(shown)} di {sym_info['count']} simboli (usa --json per l'elenco completo)._")
        else:
            add("_Nessun simbolo._")
        add("")

    return "\n".join(out).rstrip() + "\n"


# --- helper -------------------------------------------------------------------


def _security_of(data: dict):
    """Ricostruisce un oggetto Security-like dal dict JSON per riusare security_rows."""
    return _SecurityView(data["security"])


class _SecurityView:
    def __init__(self, d: dict) -> None:
        self.relro = d["relro"]
        self.canary = d["canary"]
        self.nx = d["nx"]
        self.pie = d["pie"]
        self.pie_type = d["pie_type"]
        self.fortify = d["fortify"]
        self.rpath = tuple(d["rpath"])
        self.runpath = tuple(d["runpath"])
        self.stripped = d["stripped"]
        self.static = d["static"]


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    if args.output:
        out_path = Path(args.output).expanduser()
        if out_path.exists() and out_path.is_dir():
            raise common.RevkitError(f"il percorso di output è una directory: {out_path}")

    data = build(path, with_strings=args.with_strings, with_symbols=args.with_symbols)
    if args.json:
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    else:
        text = render_markdown(data)

    if args.output:
        out_path = Path(args.output).expanduser()
        try:
            out_path.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise common.RevkitError(f"impossibile scrivere {out_path}: {exc}") from exc
        ui.note(f"report scritto in {out_path}")
    else:
        sys.stdout.write(text)
    return 0

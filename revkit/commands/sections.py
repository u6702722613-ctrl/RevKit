"""Comando `revkit sections`: sezioni ELF con flag ed entropia."""

from __future__ import annotations

import argparse

from .. import ui
from ..elf import ELF
from . import common

NAME = "sections"
HELP = "sezioni del file con flag ed entropia (utile per individuare packing)"
DESCRIPTION = """Elenca le sezioni (section header table) con indirizzo, offset, dimensione,
flag (A=alloc, W=write, X=exec) ed entropia di Shannon in bit/byte.
Un'entropia vicina a 8.0 può indicare dati compressi o cifrati (packing).

Esempi:
  revkit sections ./programma
  revkit sections ./programma --sort entropy
  revkit sections ./programma --filter debug
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument(
        "--sort",
        choices=["index", "entropy", "size", "name"],
        default="index",
        help="ordinamento (default: index)",
    )
    parser.add_argument("--filter", metavar="TEXT", help="mostra solo le sezioni che contengono TEXT nel nome")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def collect_sections(elf: ELF) -> list[dict]:
    out: list[dict] = []
    for sec in elf.sections:
        ent = elf.section_entropy(sec)
        out.append(
            {
                "index": sec.index,
                "name": sec.name,
                "type": sec.type_name,
                "address": sec.addr,
                "offset": sec.offset,
                "size": sec.size,
                "flags": sec.flags_str,
                "wx": sec.is_wx,
                "entropy": None if ent is None else round(ent, 4),
            }
        )
    return out


def _entropy_text(value: float | None) -> str:
    if value is None:
        return ui.dim("—")
    text = f"{value:.2f}"
    if value >= 7.2:
        return ui.red(text)
    if value >= 6.5:
        return ui.yellow(text)
    return text


def run(args: argparse.Namespace) -> int:
    elf = common.load_elf(args.file)
    rows = collect_sections(elf)

    if args.filter:
        needle = args.filter.lower()
        rows = [r for r in rows if needle in r["name"].lower()]

    if args.sort == "entropy":
        rows.sort(key=lambda r: r["entropy"] if r["entropy"] is not None else -1.0, reverse=True)
    elif args.sort == "size":
        rows.sort(key=lambda r: r["size"], reverse=True)
    elif args.sort == "name":
        rows.sort(key=lambda r: r["name"].lower())

    if args.json:
        common.emit_json({"file": args.file, "sections": rows})
        return 0

    print(ui.header(f"revkit · sections · {args.file}"))
    print()
    if not rows:
        print(ui.dim("nessuna sezione (header di sezione assenti o filtro troppo restrittivo)"))
        return 0

    table_rows = []
    for r in rows:
        flags = ui.red(r["flags"]) if r["wx"] else r["flags"]
        table_rows.append(
            [
                str(r["index"]),
                r["name"],
                ui.dim(r["type"]),
                f"0x{r['address']:x}",
                f"0x{r['offset']:x}",
                str(r["size"]),
                flags,
                _entropy_text(r["entropy"]),
            ]
        )
    print(
        ui.table(
            ["Nr", "Nome", "Tipo", "Indirizzo", "Offset", "Dimensione", "Flag", "Entropia"],
            table_rows,
            aligns=["right", "left", "left", "right", "right", "right", "left", "right"],
        )
    )
    return 0

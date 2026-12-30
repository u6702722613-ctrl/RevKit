"""Comando `revkit segments`: segmenti (program header) ELF."""

from __future__ import annotations

import argparse

from .. import ui
from ..elf import ELF
from . import common

NAME = "segments"
HELP = "segmenti del file (program header) con permessi e dimensioni"
DESCRIPTION = """Elenca i segmenti (program header table) con tipo, offset, indirizzo
virtuale, dimensioni in file e in memoria, permessi (R/W/X) e allineamento.
Un segmento con permessi W+X è sospetto e viene evidenziato in rosso."""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def collect_segments(elf: ELF) -> list[dict]:
    out: list[dict] = []
    for seg in elf.segments:
        out.append(
            {
                "type": seg.type_name,
                "offset": seg.offset,
                "vaddr": seg.vaddr,
                "paddr": seg.paddr,
                "filesz": seg.filesz,
                "memsz": seg.memsz,
                "flags": seg.flags_str,
                "wx": seg.is_wx,
                "align": seg.align,
            }
        )
    return out


def run(args: argparse.Namespace) -> int:
    elf = common.load_elf(args.file)
    rows = collect_segments(elf)

    if args.json:
        common.emit_json({"file": args.file, "segments": rows})
        return 0

    print(ui.header(f"revkit · segments · {args.file}"))
    print()
    if not rows:
        print(ui.dim("nessun segmento"))
        return 0

    table_rows = []
    for r in rows:
        flags = ui.red(r["flags"]) if r["wx"] else r["flags"]
        type_cell = ui.red(r["type"]) if r["wx"] else r["type"]
        table_rows.append(
            [
                type_cell,
                f"0x{r['offset']:x}",
                f"0x{r['vaddr']:x}",
                str(r["filesz"]),
                str(r["memsz"]),
                flags,
                f"0x{r['align']:x}",
            ]
        )
    print(
        ui.table(
            ["Tipo", "Offset", "VAddr", "FileSz", "MemSz", "Flag", "Align"],
            table_rows,
            aligns=["left", "right", "right", "right", "right", "left", "right"],
        )
    )
    return 0

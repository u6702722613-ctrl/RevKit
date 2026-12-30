"""Comando `revkit security`: mitigazioni di sicurezza (stile checksec)."""

from __future__ import annotations

import argparse

from .. import ui
from . import common

NAME = "security"
HELP = "mitigazioni di sicurezza: RELRO, canary, NX, PIE, Fortify, RPATH"
DESCRIPTION = """Controlla staticamente le principali mitigazioni di sicurezza del binario,
come fa checksec: RELRO, stack canary, NX, PIE, FORTIFY_SOURCE, RPATH/RUNPATH.

Il controllo è euristico e non esegue il programma."""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def run(args: argparse.Namespace) -> int:
    elf = common.load_elf(args.file)
    sec = elf.security()

    if args.json:
        common.emit_json({"file": args.file, "security": common.security_dict(sec)})
        return 0

    rows = []
    for name, status, kind, note in common.security_rows(sec):
        rows.append([name, common.paint_kind(status, kind), ui.dim(note)])

    print(ui.header(f"revkit · security · {args.file}"))
    print()
    print(ui.table(["Mitigazione", "Stato", "Note"], rows))
    return 0

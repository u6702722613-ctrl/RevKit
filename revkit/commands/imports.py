"""Comando `revkit imports`: import dinamici e librerie richieste."""

from __future__ import annotations

import argparse

from .. import ui
from ..elf import ELF, STB_WEAK
from . import common

NAME = "imports"
HELP = "simboli importati dalle librerie condivise e librerie richieste (NEEDED)"
DESCRIPTION = """Elenca i simboli dinamici non risolti (import) e le librerie condivise
richieste (DT_NEEDED). Utile per capire quali funzioni di libc o di altre
librerie usa il programma, senza eseguirlo.

Esempi:
  revkit imports ./programma
  revkit imports ./programma --filter printf
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("--filter", metavar="TEXT", help="filtra per nome (sottostringa, case-insensitive)")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def collect_imports(elf: ELF) -> list[dict]:
    out: list[dict] = []
    for sym in sorted(elf.imports, key=lambda s: s.name.lower()):
        out.append(
            {
                "name": sym.name,
                "type": sym.type_name,
                "bind": sym.bind_name,
                "weak": sym.bind == STB_WEAK,
            }
        )
    return out


def run(args: argparse.Namespace) -> int:
    elf = common.load_elf(args.file)
    imports = collect_imports(elf)
    needed = elf.needed

    if args.filter:
        needle = args.filter.lower()
        imports = [i for i in imports if needle in i["name"].lower()]

    if args.json:
        common.emit_json({"file": args.file, "needed": needed, "imports": imports})
        return 0

    print(ui.header(f"revkit · imports · {args.file}"))
    print()
    print(ui.subhead("Librerie richieste (DT_NEEDED)"))
    if needed:
        for lib in needed:
            print(f"  {lib}")
    else:
        print(ui.dim("  nessuna (binario statico?)"))
    print()
    print(ui.subhead(f"Import ({len(imports)})"))
    if not imports:
        print(ui.dim("  nessun import corrispondente"))
        return 0
    rows = []
    for item in imports:
        name = ui.dim(item["name"]) if item["weak"] else item["name"]
        rows.append([item["type"], item["bind"], name])
    print(ui.table(["Tipo", "Bind", "Nome"], rows))
    return 0

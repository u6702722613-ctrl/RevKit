"""Comando `revkit symbols`: tabella dei simboli."""

from __future__ import annotations

import argparse

from .. import ui
from ..elf import ELF, STT_FUNC, STT_OBJECT, Symbol
from . import common

NAME = "symbols"
HELP = "simboli del binario (.symtab o .dynsym) con indirizzo, tipo e binding"
DESCRIPTION = """Elenca i simboli del binario. Di default usa .symtab (se presente) e, per
binari stripped, ripiega su .dynsym. Con --dynamic forza .dynsym.

Esempi:
  revkit symbols ./programma
  revkit symbols ./programma --filter main
  revkit symbols ./programma --dynamic --sort name --limit 20
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("--dynamic", action="store_true", help="usa solo .dynsym (simboli dinamici)")
    parser.add_argument("--filter", metavar="TEXT", help="filtra per nome (sottostringa, case-insensitive)")
    parser.add_argument(
        "--sort",
        choices=["address", "name", "size"],
        default="address",
        help="ordinamento (default: address)",
    )
    parser.add_argument("--limit", type=int, default=0, metavar="N", help="mostra al massimo N simboli (0 = tutti)")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def symbol_dict(sym: Symbol) -> dict:
    return {
        "name": sym.name,
        "value": sym.value,
        "size": sym.size,
        "type": sym.type_name,
        "bind": sym.bind_name,
        "visibility": sym.visibility,
        "ndx": sym.shndx_name,
        "defined": sym.defined,
    }


def collect_symbols(elf: ELF, dynamic: bool = False) -> tuple[str, list[dict]]:
    """Ritorna (sorgente, simboli) con i soli simboli con nome, ordinati per indirizzo."""
    if dynamic:
        source, syms = ".dynsym", elf.dynsym
    elif elf.symbols:
        source, syms = ".symtab", elf.symbols
    else:
        source, syms = ".dynsym", elf.dynsym
    named = [s for s in syms if s.name]
    # definiti prima (per indirizzo), poi gli import/undefined
    named.sort(key=lambda s: (0 if s.defined else 1, s.value, s.name))
    return source, [symbol_dict(s) for s in named]


def _type_cell(type_name: str) -> str:
    if type_name == "FUNC":
        return ui.cyan(type_name)
    if type_name == "OBJECT":
        return ui.green(type_name)
    if type_name in ("FILE", "SECTION"):
        return ui.dim(type_name)
    return type_name


def run(args: argparse.Namespace) -> int:
    elf = common.load_elf(args.file)
    source, items = collect_symbols(elf, dynamic=args.dynamic)

    if args.filter:
        needle = args.filter.lower()
        items = [s for s in items if needle in s["name"].lower()]
    if args.sort == "name":
        items.sort(key=lambda s: s["name"].lower())
    elif args.sort == "size":
        items.sort(key=lambda s: s["size"], reverse=True)

    total = len(items)
    shown = items[: args.limit] if args.limit and args.limit > 0 else items

    if args.json:
        common.emit_json({"file": args.file, "source": source, "total": total, "symbols": shown})
        return 0

    print(ui.header(f"revkit · symbols · {args.file}"))
    desc = f"  tabella {source} · {total} simboli"
    if len(shown) < total:
        desc += f" · mostrati {len(shown)}"
    print(ui.dim(desc))
    if not args.dynamic and not elf.symbols:
        print(ui.dim("  nessun .symtab (binario stripped): uso .dynsym"))
    print()

    if not shown:
        print(ui.dim("  nessun simbolo corrispondente"))
        return 0

    rows = []
    for s in shown:
        addr = f"0x{s['value']:x}" if (s["defined"] or s["value"]) else ui.dim("—")
        rows.append(
            [
                addr,
                str(s["size"]),
                _type_cell(s["type"]),
                s["bind"],
                s["visibility"],
                s["ndx"],
                s["name"],
            ]
        )
    print(
        ui.table(
            ["Indirizzo", "Size", "Tipo", "Bind", "Vis", "Ndx", "Nome"],
            rows,
            aligns=["right", "right", "left", "left", "left", "left", "left"],
        )
    )
    return 0

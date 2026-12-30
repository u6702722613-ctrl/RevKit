"""Comando `revkit doctor`: stato degli strumenti esterni."""

from __future__ import annotations

import argparse

from .. import runner, ui

NAME = "doctor"
HELP = "controlla quali strumenti esterni sono installati e cosa manca"
DESCRIPTION = """Mostra lo stato degli strumenti esterni che revkit può usare, a cosa servono
e come installarli. I comandi info, security, sections, segments, symbols,
imports, hexdump, patch e report funzionano anche senza strumenti esterni."""

# (etichetta, nomi eseguibili alternativi, uso, chiave per hint)
TOOLS = [
    ("file", ("file",), "descrizione del tipo di file (info)", "file"),
    ("objdump", ("objdump",), "disassemblaggio (disasm)", "objdump"),
    ("strings", ("strings",), "estrazione stringhe (strings)", "strings"),
    ("strace", ("strace",), "tracciamento syscall (trace)", "strace"),
    ("ltrace", ("ltrace",), "tracciamento chiamate a libreria (trace --ltrace)", "ltrace"),
    ("radare2 / rizin", ("r2", "radare2", "rizin"), "decompilazione (decompile)", "r2"),
    ("ROPgadget", ("ROPgadget",), "ricerca gadget ROP (gadgets)", "ROPgadget"),
    ("ropper", ("ropper",), "alternativa per gadget ROP (gadgets)", "ropper"),
]


def add_arguments(parser: argparse.ArgumentParser) -> None:
    pass


def run(args: argparse.Namespace) -> int:
    rows = []
    found_count = 0
    for label, names, usage, hint_key in TOOLS:
        path = runner.find(*names)
        if path:
            found_count += 1
            status = ui.green("ok")
            location = path
        else:
            status = ui.yellow("mancante")
            location = ui.dim("—")
        install = runner.hint_for(hint_key)
        rows.append([label, status, location, usage, ui.dim(install)])

    print(ui.header("revkit · doctor"))
    print()
    print(
        ui.table(
            ["Strumento", "Stato", "Percorso", "Usato per", "Installazione"],
            rows,
        )
    )
    print()
    print(ui.dim(f"{found_count} di {len(TOOLS)} strumenti esterni disponibili."))
    print(ui.dim("Senza strumenti esterni restano disponibili: info, security, sections, segments,"))
    print(ui.dim("symbols, imports, hexdump, patch, report e strings (con fallback integrato)."))
    return 0

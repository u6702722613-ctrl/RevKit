"""Comando `revkit decompile`: decompilazione via radare2/rizin."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Optional

from .. import runner, ui
from ..elf import ELF, STT_FUNC
from ..errors import RevkitError
from . import common

NAME = "decompile"
HELP = "decompilazione di una funzione con radare2/rizin (pdc o pdg)"
DESCRIPTION = """Decompila una funzione usando radare2 (o rizin) tramite i comandi pdc
(decompilatore integrato) o pdg (richiede il plugin r2ghidra).
FUNC può essere un nome simbolo (es. main, sym.main) o un indirizzo (es. 0x401136).
Richiede radare2 o rizin installati nel sistema (vedi 'revkit doctor').

Esempi:
  revkit decompile ./programma main
  revkit decompile ./programma 0x401136 --mode pdc
  revkit decompile ./programma main --mode pdg --fast
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("func", metavar="FUNC", help="nome o indirizzo della funzione")
    parser.add_argument(
        "--mode",
        choices=["pdc", "pdg"],
        default="pdc",
        help="motore di decompilazione: pdc (integrato) o pdg (r2ghidra) (default pdc)",
    )
    parser.add_argument("--fast", action="store_true", help="analisi rapida (aa invece di aaa)")


def resolve_symbol_address(elf: ELF, func: str) -> Optional[int]:
    """Cerca FUNC nei simboli ELF (anche con prefissi stile r2) e ritorna l'indirizzo."""
    name = func
    for prefix in ("sym.imp.", "imp.", "sym.", "func.", "fcn.", "loc."):
        if name.startswith(prefix) and len(name) > len(prefix):
            name = name[len(prefix):]
            break
    matches = []
    for table in (elf.symbols, elf.dynsym):
        for sym in table:
            if sym.name in (func, name) and sym.defined:
                matches.append(sym)
    if not matches:
        return None
    # preferisci le funzioni
    funcs = [s for s in matches if s.type == STT_FUNC]
    chosen = (funcs or matches)[0]
    return chosen.value


def _parse_address(text: str) -> Optional[int]:
    try:
        return int(text, 0)
    except ValueError:
        return None


def _r2_command(tool: str, path: Path, commands: list[str]) -> list[str]:
    cmd = [tool, "-q", "-e", "scr.color=false"]
    for item in commands:
        cmd += ["-c", item]
    cmd.append(str(path.resolve()))
    return cmd


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    func = args.func.strip()
    if not func or any(ch.isspace() for ch in func):
        raise RevkitError(f"nome funzione non valido: {args.func!r}")

    tool_name, tool = runner.require_any("r2", "radare2", "rizin")
    analysis = "aa" if args.fast else "aaa"

    # 1) indirizzo numerico esplicito
    address = _parse_address(func)
    if address is not None and address < 0:
        raise RevkitError(f"indirizzo non valido: {func} (deve essere >= 0)")

    # 2) nome simbolo risolto con il parser ELF integrato (evita nomi flag r2 ambigui)
    if address is None:
        try:
            elf: Optional[ELF] = common.load_elf(str(path))
        except RevkitError:
            elf = None
        if elf is not None:
            address = resolve_symbol_address(elf, func)

    if address is not None:
        commands = [analysis, f"s 0x{address:x}", args.mode, "q"]
        proc = runner.run(_r2_command(tool, path, commands), timeout=600)
        out = (proc.stdout or "").strip()
    else:
        # 3) nome specifico di r2/rizin (es. entry0, fcn.00401136): valida con `f~`
        commands = [
            analysis,
            "?e __RVK_FLAGS__",
            f"f~{re.escape(func)}",
            "?e __RVK_END__",
            f"s {func}",
            "?e __RVK_PDC__",
            args.mode,
            "q",
        ]
        proc = runner.run(_r2_command(tool, path, commands), timeout=600)
        lines = (proc.stdout or "").splitlines()
        try:
            start = lines.index("__RVK_FLAGS__")
            end = lines.index("__RVK_END__")
            pdc = lines.index("__RVK_PDC__")
        except ValueError:
            start = end = pdc = -1
        if start != -1 and end != -1 and pdc != -1 and start < end < pdc:
            flags = [line for line in lines[start + 1 : end] if line.strip()]
            if not flags:
                ui.error(f"funzione '{func}' non trovata nel binario")
                ui.hint(
                    "controlla il nome con: revkit symbols "
                    + args.file
                    + "  (oppure usa un indirizzo, es. 0x401136)"
                )
                return 1
            out = "\n".join(lines[pdc + 1 :]).strip()
        else:
            out = "\n".join(lines).strip()

    if not out:
        ui.error(f"{tool_name} non ha prodotto output per '{func}'")
        if args.mode == "pdg":
            ui.hint("la modalità pdg richiede il plugin r2ghidra (r2pm -ci r2ghidra)")
        else:
            ui.hint("verifica che la funzione esista con: revkit symbols " + args.file)
        return 1
    print(out)
    return 0

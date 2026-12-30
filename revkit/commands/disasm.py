"""Comando `revkit disasm`: disassemblaggio tramite objdump."""

from __future__ import annotations

import argparse
import re

from .. import runner, ui
from ..elf import ELF, ElfError
from ..errors import RevkitError
from . import common

NAME = "disasm"
HELP = "disassemblaggio con objdump (sintassi Intel o AT&T, per funzione o intervallo)"
DESCRIPTION = """Disassembla il binario usando objdump (binutils).
Senza opzioni disassembla tutte le sezioni eseguibili; con --func limita a una
funzione (simbolo), con --start/--stop a un intervallo di indirizzi.

Esempi:
  revkit disasm ./programma
  revkit disasm ./programma --func main
  revkit disasm ./programma --start 0x401136 --stop 0x401180
  revkit disasm ./programma --att --func main
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file da disassemblare")
    parser.add_argument("--func", metavar="NOME", help="disassembla solo la funzione indicata")
    parser.add_argument("--start", metavar="ADDR", help="indirizzo iniziale (es. 0x401000)")
    parser.add_argument("--stop", metavar="ADDR", help="indirizzo finale, escluso (es. 0x401100)")
    parser.add_argument("--att", action="store_true", help="sintassi AT&T invece di Intel")
    parser.add_argument("--no-bytes", action="store_true", help="omette i byte grezzi delle istruzioni")


def _is_x86(path) -> bool:
    try:
        return ELF(path).machine_name in ("x86", "x86-64")
    except ElfError:
        return False


_INSN_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s")


def extract_function(output: str, func: str) -> str:
    """Estrae solo il blocco della funzione dall'output di objdump --disassemble."""
    lines = output.splitlines()
    marker = f"<{func}>:"
    start = next((i for i, line in enumerate(lines) if marker in line), None)
    if start is None:
        return ""
    block = [lines[start]]
    for line in lines[start + 1 :]:
        if _INSN_RE.match(line):
            block.append(line)
        else:
            break
    return "\n".join(block)


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    if args.func and (args.start or args.stop):
        raise RevkitError("usa --func oppure --start/--stop, non entrambi")

    tool = runner.require_tool("objdump")
    cmd = [tool, "-d"]
    if not args.att and _is_x86(path):
        cmd += ["-M", "intel"]
    if args.no_bytes:
        cmd.append("--no-show-raw-insn")
    if args.func:
        cmd.append(f"--disassemble={args.func}")
    if args.start:
        cmd.append(f"--start-address={common.parse_int(args.start, '--start')}")
    if args.stop:
        cmd.append(f"--stop-address={common.parse_int(args.stop, '--stop')}")
    cmd += ["--", str(path.resolve())]

    proc = runner.run(cmd, timeout=300)
    out = proc.stdout.rstrip()
    if args.func:
        out = extract_function(out, args.func)
        if not out:
            ui.error(f"funzione '{args.func}' non trovata")
            ui.hint("controlla i simboli disponibili con: revkit symbols " + args.file)
            return 1
    if not out:
        ui.error("objdump non ha prodotto output")
        return 1
    print(out)
    return 0

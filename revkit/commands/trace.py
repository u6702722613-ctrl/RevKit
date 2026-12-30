"""Comando `revkit trace`: tracciamento dinamico con strace/ltrace."""

from __future__ import annotations

import argparse

from .. import runner, ui
from ..errors import RevkitError

NAME = "trace"
HELP = "traccia syscall (strace) o chiamate a libreria (ltrace) di un comando"
DESCRIPTION = """Esegue un comando sotto strace (default) o ltrace (--ltrace) e mostra il
tracciato. Utile per capire cosa fa davvero un programma: file aperti, rete,
chiamate a libreria, confronti di stringhe, ecc.

Il comando da tracciare va dopo le opzioni di revkit; usa -- se il comando
inizia con un'opzione.

Esempi:
  revkit trace -- ./programma arg1
  revkit trace -e trace=openat,read -- ./programma
  revkit trace -f -o trace.log -- ./programma
  revkit trace --ltrace -e "strcmp+memcmp" -- ./programma
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ltrace", action="store_true", help="usa ltrace (chiamate a libreria) invece di strace")
    parser.add_argument("-f", "--follow", action="store_true", help="segui i processi figli (fork)")
    parser.add_argument(
        "-e",
        "--filter",
        metavar="EXPR",
        help="filtro (strace: es. 'trace=openat,read'; ltrace: es. 'strcmp+printf')",
    )
    parser.add_argument("-o", "--output", metavar="FILE", help="scrivi il trace su file (solo strace)")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, metavar="-- COMANDO [ARGS...]", help="comando da tracciare")


def run(args: argparse.Namespace) -> int:
    target = list(args.cmd)
    if target and target[0] == "--":
        target = target[1:]
    if not target:
        raise RevkitError("specifica il comando da tracciare, es.: revkit trace -- ./programma arg1")

    if args.ltrace:
        if args.output:
            raise RevkitError("--output è supportato solo con strace")
        tool = runner.require_tool("ltrace")
        cmd = [tool]
        if args.follow:
            cmd.append("-f")
        if args.filter:
            cmd += ["-e", args.filter]
    else:
        tool = runner.require_tool("strace")
        cmd = [tool]
        if args.follow:
            cmd.append("-f")
        if args.filter:
            cmd += ["-e", args.filter]
        if args.output:
            cmd += ["-o", args.output]

    if target[0].startswith("-"):
        cmd.append("--")
    cmd += target

    code = runner.run_passthrough(cmd)
    if args.output:
        ui.note(f"trace scritto in {args.output}")
    return code

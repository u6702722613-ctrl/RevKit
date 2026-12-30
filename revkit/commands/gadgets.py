"""Comando `revkit gadgets`: ricerca di gadget ROP."""

from __future__ import annotations

import argparse

from .. import runner, ui
from . import common

NAME = "gadgets"
HELP = "ricerca gadget ROP con ROPgadget o ropper"
DESCRIPTION = """Cerca gadget ROP nel binario usando ROPgadget (preferito) oppure ropper.
Strumenti esterni: installali con 'pipx install ROPgadget' o 'pipx install ropper'.

Esempi:
  revkit gadgets ./programma
  revkit gadgets ./programma --only "pop|ret"
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("--only", metavar="REGEX", help="filtra i gadget (es. 'pop|ret')")
    parser.add_argument(
        "--depth",
        type=int,
        default=0,
        metavar="N",
        help="profondità massima in istruzioni (solo ROPgadget; 0 = default)",
    )


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    target = str(path.resolve())

    if runner.which("ROPgadget"):
        tool = runner.require_tool("ROPgadget")
        cmd = [tool, "--binary", target]
        if args.only:
            cmd += ["--only", args.only]
        if args.depth > 0:
            cmd += ["--depth", str(args.depth)]
    elif runner.which("ropper"):
        tool = runner.require_tool("ropper")
        cmd = [tool, "--file", target, "--nocolor"]
        if args.only:
            cmd += ["--search", args.only]
    else:
        raise runner.ToolError(
            "nessuno strumento per gadget ROP è installato (ROPgadget o ropper)",
            hint="pipx install ROPgadget   (oppure: pipx install ropper)",
        )

    proc = runner.run(cmd, timeout=300)
    out = (proc.stdout or "").rstrip()
    if out:
        print(out)
    else:
        ui.note("nessun gadget trovato")
    return 0

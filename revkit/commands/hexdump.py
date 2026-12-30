"""Comando `revkit hexdump`: visualizzazione esadecimale."""

from __future__ import annotations

import argparse

from .. import hexfmt, ui
from ..errors import RevkitError
from . import common

NAME = "hexdump"
HELP = "visualizzazione esadecimale con colonna ASCII (offset e lunghezza configurabili)"
DESCRIPTION = """Mostra il contenuto del file in esadecimale con offset, byte e colonna ASCII.

Esempi:
  revkit hexdump ./programma
  revkit hexdump ./programma --offset 0x1000 --length 128
  revkit hexdump ./programma --offset 0 --length 0   # tutto il file
"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file da mostrare")
    parser.add_argument("-o", "--offset", default="0", metavar="N", help="offset iniziale, decimale o 0x... (default 0)")
    parser.add_argument(
        "-l", "--length", default="256", metavar="N", help="numero di byte da mostrare, 0 = tutto (default 256)"
    )
    parser.add_argument("-w", "--width", type=int, default=16, metavar="N", help="byte per riga (default 16)")


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    offset = common.parse_int(args.offset, "offset")
    length = common.parse_int(args.length, "lunghezza")
    if offset < 0:
        raise RevkitError("l'offset non può essere negativo")
    if length < 0:
        raise RevkitError("la lunghezza non può essere negativa")
    if args.width < 1 or args.width > 64:
        raise RevkitError("--width deve essere compreso tra 1 e 64")

    size = path.stat().st_size
    if offset > size:
        raise RevkitError(f"offset 0x{offset:x} oltre la fine del file ({size} byte)")
    if size == 0:
        ui.note("il file è vuoto")
        return 0

    try:
        with path.open("rb") as fh:
            fh.seek(offset)
            data = fh.read(length) if length else fh.read()
    except OSError as exc:
        raise RevkitError(f"impossibile leggere {path}: {exc}") from exc

    if not data:
        print(ui.dim("(nessun byte da mostrare)"))
        return 0

    for line in hexfmt.hexdump_lines(data, base_offset=offset, width=args.width):
        print(line)
    return 0

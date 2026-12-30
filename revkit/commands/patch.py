"""Comando `revkit patch`: modifica di byte con creazione di una copia."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from .. import hexfmt, ui
from ..errors import RevkitError
from . import common

NAME = "patch"
HELP = "modifica byte a un offset (crea una copia, l'originale non viene toccato)"
DESCRIPTION = """Sovrascrive i byte a partire da OFFSET con la sequenza esadecimale indicata.
Per sicurezza l'originale non viene mai modificato: viene creato FILE.patched
(oppure il file indicato con -o/--output). Usa --in-place per modificare
direttamente l'originale.

Formati accettati per --bytes: "90 90", "9090", "0x90,0x90", "\\x90\\x90".

Esempi:
  revkit patch ./programma --offset 0x1180 --bytes "90 90 90 90"
  revkit patch ./programma --offset 0x2000 --bytes "\\x90\\x90" -o ./programma.patchato
  revkit patch ./programma --offset 0x1180 --bytes "c3" --in-place
"""

_HEX_DIGITS = set("0123456789abcdefABCDEF")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file da modificare")
    parser.add_argument("--offset", required=True, metavar="OFFSET", help="offset in byte, decimale o 0x...")
    parser.add_argument("--bytes", required=True, metavar="HEX", help="byte da scrivere, es. \"90 90\" o \"\\x90\\x90\"")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("-o", "--output", metavar="FILE", help="file di destinazione (default: FILE.patched)")
    group.add_argument("--in-place", action="store_true", help="modifica il file originale")


def parse_hex_bytes(text: str) -> bytes:
    """Converte una sequenza esadecimale testuale in bytes."""
    cleaned = text
    for token in (",", "\\x", "\\X", "0x", "0X"):
        cleaned = cleaned.replace(token, " ")
    out = bytearray()
    for tok in cleaned.split():
        if len(tok) % 2 or any(ch not in _HEX_DIGITS for ch in tok):
            raise RevkitError(f"sequenza esadecimale non valida: {tok!r}")
        out.extend(bytes.fromhex(tok))
    if not out:
        raise RevkitError("nessun byte specificato in --bytes")
    return bytes(out)


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    offset = common.parse_int(args.offset, "offset")
    if offset < 0:
        raise RevkitError("l'offset non può essere negativo")
    patch = parse_hex_bytes(args.bytes)

    try:
        original = path.read_bytes()
    except OSError as exc:
        raise RevkitError(f"impossibile leggere {path}: {exc}") from exc
    end = offset + len(patch)
    if end > len(original):
        raise RevkitError(
            f"la patch eccede la fine del file: offset 0x{offset:x} + {len(patch)} byte "
            f"> {len(original)} byte"
        )

    if args.in_place:
        out_path = path
    elif args.output:
        out_path = Path(args.output).expanduser()
        if out_path.exists() and out_path.resolve() == path.resolve():
            raise RevkitError("il file di output coincide con l'originale: usa --in-place")
    else:
        out_path = path.with_name(path.name + ".patched")

    old = original[offset:end]
    patched = original[:offset] + patch + original[end:]

    try:
        if args.in_place:
            path.write_bytes(patched)
        else:
            if out_path.parent and not out_path.parent.exists():
                out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(patched)
            try:
                os.chmod(out_path, path.stat().st_mode & 0o777)
            except OSError:
                pass
    except OSError as exc:
        raise RevkitError(f"impossibile scrivere {out_path}: {exc}") from exc

    print(ui.header(f"revkit · patch · {path}"))
    print()
    print(
        ui.kv(
            [
                ("Offset", f"0x{offset:x}"),
                ("Byte modificati", str(len(patch))),
                ("Prima", old.hex(" ")),
                ("Dopo", patch.hex(" ")),
                ("Output", str(out_path)),
            ]
        )
    )
    print()
    for line in hexfmt.hexdump_lines(patched[offset:end], base_offset=offset, width=16):
        print(line)
    return 0

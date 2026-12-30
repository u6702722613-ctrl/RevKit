"""Comando `revkit info`: panoramica del binario."""

from __future__ import annotations

import argparse
from pathlib import Path

from .. import runner, ui
from ..elf import ELF
from ..errors import RevkitError
from . import common

NAME = "info"
HELP = "panoramica del binario: hash, header ELF, sicurezza e librerie richieste"
DESCRIPTION = """Mostra una panoramica completa del file: dimensione, hash, descrizione del
tipo di file, campi principali dell'header ELF, mitigazioni di sicurezza
(stile checksec) e librerie condivise richieste (DT_NEEDED)."""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="file ELF da analizzare")
    parser.add_argument("--json", action="store_true", help="output in formato JSON")


def file_description(path: Path) -> str | None:
    """Descrizione del file tramite il comando `file` (se installato)."""
    tool = runner.which("file")
    if not tool:
        return None
    try:
        proc = runner.run([tool, "-b", "--", str(path.resolve())])
    except RevkitError:
        return None
    text = proc.stdout.strip()
    return text or None


def type_hint(elf: ELF) -> str:
    if elf.e_type == 3:  # ET_DYN
        return "eseguibile PIE" if elf.interp else "libreria condivisa (DSO)"
    if elf.e_type == 2:  # ET_EXEC
        return "eseguibile non-PIE"
    if elf.e_type == 1:  # ET_REL
        return "file oggetto rilocabile"
    if elf.e_type == 4:  # ET_CORE
        return "core dump"
    return "sconosciuto"


def collect(elf: ELF, path: Path) -> dict:
    sec = elf.security()
    return {
        "file": str(path),
        "size": len(elf.data),
        "hashes": common.file_hashes(path),
        "file_type": file_description(path),
        "elf": {
            "class": f"{elf.bits}-bit",
            "endian": elf.endian_name,
            "type": elf.type_name,
            "type_hint": type_hint(elf),
            "machine": elf.machine_name,
            "entry": f"0x{elf.e_entry:x}",
            "interp": elf.interp,
            "stripped": sec.stripped,
            "static": sec.static,
            "sections": len(elf.sections),
            "segments": len(elf.segments),
        },
        "security": common.security_dict(sec),
        "needed": elf.needed,
        "soname": elf.soname,
    }


def _print_overview(data: dict) -> None:
    hashes = data["hashes"]
    pairs = [
        ("File", data["file"]),
        ("Dimensione", f"{ui.human_size(data['size'])} ({data['size']} byte)"),
        ("MD5", hashes["md5"]),
        ("SHA-1", hashes["sha1"]),
        ("SHA-256", hashes["sha256"]),
    ]
    if data["file_type"]:
        pairs.append(("Tipo file", data["file_type"]))
    print(ui.kv(pairs))


def run(args: argparse.Namespace) -> int:
    path = common.require_file(args.file)
    elf = common.load_elf(args.file)
    data = collect(elf, path)

    if args.json:
        common.emit_json(data)
        return 0

    sel = data["elf"]
    sec_rows = {name: (status, kind) for name, status, kind, _ in common.security_rows(elf.security())}

    print(ui.header(f"revkit · info · {data['file']}"))
    print()
    _print_overview(data)

    print()
    print(ui.subhead("ELF"))
    print(
        ui.kv(
            [
                ("Classe", sel["class"]),
                ("Endianness", sel["endian"]),
                ("Tipo", f"{sel['type']} ({sel['type_hint']})"),
                ("Architettura", sel["machine"]),
                ("Entry point", sel["entry"]),
                ("Interprete", sel["interp"] or ui.dim("—")),
                ("Stripped", ui.red("Sì") if sel["stripped"] else ui.green("No")),
                ("Statico", "Sì" if sel["static"] else "No"),
                ("Sezioni", str(sel["sections"])),
                ("Segmenti", str(sel["segments"])),
            ]
        )
    )

    print()
    print(ui.subhead("Sicurezza"))
    sec_label = {"RELRO": "RELRO", "Stack canary": "Canary", "NX": "NX", "PIE": "PIE", "Fortify": "Fortify",
                 "RPATH": "RPATH", "RUNPATH": "RUNPATH", "Simboli": "Simboli"}
    pairs = []
    for name, label in sec_label.items():
        status, kind = sec_rows[name]
        pairs.append((label, common.paint_kind(status, kind)))
    print(ui.kv(pairs))

    print()
    print(ui.subhead("Librerie richieste (NEEDED)"))
    if elf.needed:
        for lib in elf.needed:
            print(f"  {lib}")
    else:
        print(ui.dim("  nessuna (binario statico?)"))
    if data["soname"]:
        print()
        print(ui.kv([("SONAME", data["soname"])]))
    return 0

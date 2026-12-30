"""Comandi di revkit. Ogni modulo espone NAME, HELP, DESCRIPTION, add_arguments(), run()."""

from __future__ import annotations

from . import (
    decompile,
    disasm,
    doctor,
    gadgets,
    hexdump,
    imports,
    info,
    patch,
    report,
    sections,
    security,
    segments,
    strings,
    symbols,
    trace,
)

COMMANDS = [
    info,
    security,
    sections,
    segments,
    symbols,
    imports,
    strings,
    hexdump,
    disasm,
    decompile,
    gadgets,
    trace,
    patch,
    report,
    doctor,
]

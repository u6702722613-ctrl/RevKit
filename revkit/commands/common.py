"""Helper condivisi dai comandi."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .. import ui
from ..elf import ELF, ElfError, Security
from ..errors import RevkitError


def require_file(path_str: str) -> Path:
    """Verifica che il percorso esista e sia un file regolare."""
    path = Path(path_str).expanduser()
    if not path.exists():
        raise RevkitError(f"file non trovato: {path}")
    if not path.is_file():
        raise RevkitError(f"non è un file regolare: {path}")
    return path


def load_elf(path_str: str) -> ELF:
    path = require_file(path_str)
    try:
        return ELF(path)
    except ElfError as exc:
        raise RevkitError(f"{path}: {exc}") from exc


def parse_int(value: str, what: str = "valore") -> int:
    try:
        return int(str(value), 0)
    except ValueError:
        raise RevkitError(
            f"{what} non valido: {value!r} (usa un intero, es. 4096 o 0x1000)"
        ) from None


def emit_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def file_hashes(path: Path) -> dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
    except OSError as exc:
        raise RevkitError(f"impossibile leggere {path}: {exc}") from exc
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def security_dict(sec: Security) -> dict[str, Any]:
    return {
        "relro": sec.relro,
        "canary": sec.canary,
        "nx": sec.nx,
        "pie": sec.pie,
        "pie_type": sec.pie_type,
        "fortify": sec.fortify,
        "rpath": list(sec.rpath),
        "runpath": list(sec.runpath),
        "stripped": sec.stripped,
        "static": sec.static,
    }


_KIND_COLORS = {
    "ok": ui.green,
    "warn": ui.yellow,
    "bad": ui.red,
    "info": lambda s: str(s),
}


def paint_kind(text: str, kind: str) -> str:
    return _KIND_COLORS.get(kind, _KIND_COLORS["info"])(text)


def security_rows(sec: Security) -> list[tuple[str, str, str, str]]:
    """Righe (nome, stato, kind, nota) per la tabella delle mitigazioni.

    kind: "ok" | "warn" | "bad" | "info" — usato per colorare e per il report.
    """
    relro_notes = {
        "Full": "GOT in sola lettura dopo il caricamento (BIND_NOW)",
        "Partial": "solo una parte del GOT è protetta (PT_GNU_RELRO)",
        "No": "GOT scrivibile: nessun PT_GNU_RELRO",
    }
    relro_kinds = {"Full": "ok", "Partial": "warn", "No": "bad"}
    rows: list[tuple[str, str, str, str]] = [
        ("RELRO", sec.relro, relro_kinds.get(sec.relro, "warn"), relro_notes.get(sec.relro, ""))
    ]

    rows.append(
        (
            "Stack canary",
            "Sì" if sec.canary else "No",
            "ok" if sec.canary else "bad",
            "__stack_chk_fail rilevato" if sec.canary else "nessun controllo sullo stack",
        )
    )

    if sec.nx is None:
        rows.append(("NX", "Sconosciuto", "warn", "segmento PT_GNU_STACK assente"))
    elif sec.nx:
        rows.append(("NX", "Sì", "ok", "stack non eseguibile"))
    else:
        rows.append(("NX", "No", "bad", "stack eseguibile"))

    if sec.pie:
        if sec.pie_type == "DSO":
            rows.append(("PIE", "Sì (DSO)", "ok", "libreria condivisa position-independent"))
        else:
            rows.append(("PIE", "Sì (PIE)", "ok", "eseguibile position-independent"))
    elif sec.pie_type == "EXEC":
        rows.append(("PIE", "No", "bad", "eseguibile ET_EXEC: indirizzi fissi"))
    else:
        rows.append(("PIE", "No", "warn", f"tipo ELF {sec.pie_type}"))

    rows.append(
        (
            "Fortify",
            "Sì" if sec.fortify else "No",
            "ok" if sec.fortify else "warn",
            "funzioni *_chk rilevate" if sec.fortify else "nessuna funzione fortificata",
        )
    )

    rpath = ", ".join(sec.rpath)
    rows.append(
        (
            "RPATH",
            rpath if rpath else "—",
            "bad" if sec.rpath else "ok",
            "percorso di ricerca librerie (deprecato)" if sec.rpath else "assente",
        )
    )
    runpath = ", ".join(sec.runpath)
    rows.append(
        (
            "RUNPATH",
            runpath if runpath else "—",
            "bad" if sec.runpath else "ok",
            "percorso di ricerca librerie" if sec.runpath else "assente",
        )
    )
    rows.append(
        (
            "Simboli",
            "assenti (stripped)" if sec.stripped else "presenti",
            "warn" if sec.stripped else "ok",
            "nessuna .symtab" if sec.stripped else ".symtab presente",
        )
    )
    return rows

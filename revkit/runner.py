"""Esecuzione di strumenti esterni con errori chiari e suggerimenti di installazione."""

from __future__ import annotations

import shutil
import subprocess
from typing import Sequence

from .errors import RevkitError

INSTALL_HINTS = {
    "file": "sudo apt install file",
    "objdump": "sudo apt install binutils",
    "strings": "sudo apt install binutils",
    "strace": "sudo apt install strace",
    "ltrace": "sudo apt install ltrace",
    "r2": "sudo apt install radare2  (oppure rizin: sudo apt install rizin)",
    "rizin": "sudo apt install rizin",
    "ROPgadget": "pipx install ROPgadget",
    "ropper": "pipx install ropper",
}


class ToolError(RevkitError):
    """Strumento esterno mancante o fallito."""


def which(name: str) -> str | None:
    return shutil.which(name)


def find(*names: str) -> str | None:
    """Percorso del primo strumento disponibile tra quelli richiesti."""
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def hint_for(name: str) -> str:
    return INSTALL_HINTS.get(name, "")


def require_tool(name: str) -> str:
    """Restituisce il percorso dello strumento o solleva ToolError con hint."""
    path = shutil.which(name)
    if path is None:
        raise ToolError(f"strumento '{name}' non trovato nel PATH", hint=hint_for(name) or None)
    return path


def require_any(*names: str) -> tuple[str, str]:
    """Come require_tool, ma accetta più nomi alternativi. Ritorna (nome, percorso)."""
    for name in names:
        path = shutil.which(name)
        if path:
            return name, path
    hint = next((h for h in (hint_for(n) for n in names) if h), None)
    raise ToolError(
        f"nessuno di questi strumenti è installato: {', '.join(names)}",
        hint=hint,
    )


def run(
    cmd: Sequence[str],
    *,
    check: bool = True,
    timeout: float | None = 120,
) -> subprocess.CompletedProcess[str]:
    """Esegue un comando catturando stdout/stderr come testo."""
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"strumento '{cmd[0]}' non trovato", hint=hint_for(cmd[0]) or None) from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"'{cmd[0]}' ha impiegato troppo tempo (timeout {timeout}s)") from exc
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        message = f"'{cmd[0]}' è terminato con codice {proc.returncode}"
        if detail:
            message += f": {detail.splitlines()[-1]}"
        raise ToolError(message, returncode_hint(cmd[0]))
    return proc


def returncode_hint(tool: str) -> str | None:
    hint = hint_for(tool)
    return hint or None


def run_passthrough(cmd: Sequence[str]) -> int:
    """Esegue un comando lasciando stdout/stderr collegati al terminale."""
    try:
        proc = subprocess.run(list(cmd), check=False)
    except FileNotFoundError as exc:
        raise ToolError(f"strumento '{cmd[0]}' non trovato", hint=hint_for(cmd[0]) or None) from exc
    except KeyboardInterrupt:
        return 130
    return proc.returncode

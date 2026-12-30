"""Gerarchia di errori gestiti da revkit."""

from __future__ import annotations


class RevkitError(Exception):
    """Errore previsto: viene mostrato all'utente senza traceback."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint

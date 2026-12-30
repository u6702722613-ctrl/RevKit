"""Formattazione hexdump con offset, byte hex e colonna ASCII."""

from __future__ import annotations

from typing import List

from . import ui


def _hex_cells(chunk: bytes, width: int) -> str:
    cells: list[str] = []
    for j, b in enumerate(chunk):
        if width >= 4 and j == width // 2:
            cells.append("")
        cells.append(f"{b:02x}")
    return " ".join(cells)


def hexdump_lines(data: bytes, base_offset: int = 0, width: int = 16) -> List[str]:
    """Righe di hexdump (senza newline finale) con colori se abilitati.

    base_offset è l'offset del file corrispondente a data[0].
    """
    if not data or width < 1:
        return []
    digits = max(8, len(f"{base_offset + len(data) - 1:x}"))
    if width >= 4:
        hex_width = width * 3  # 2 char/byte + separatori, più spazio a metà
    else:
        hex_width = width * 3 - 1

    lines: list[str] = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        offset = base_offset + i
        plain_hex = _hex_cells(chunk, width)
        pad = " " * (hex_width - len(plain_hex))
        ascii_cells = []
        for b in chunk:
            ch = chr(b) if 0x20 <= b <= 0x7E else "."
            ascii_cells.append(ui.magenta(ch) if 0x20 <= b <= 0x7E else ui.dim(ch))
        ascii_text = "".join(ascii_cells) + " " * (width - len(chunk))
        lines.append(
            f"{ui.cyan(f'{offset:0{digits}x}')}  {plain_hex}  {ascii_text}{pad}".rstrip()
        )
    return lines

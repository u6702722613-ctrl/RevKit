"""Dashboard interattiva di revkit.

Si apre eseguendo ``revkit`` senza argomenti in un terminale: mostra il banner
grande, l'elenco di tutti i comandi e permette di eseguirli senza ricordare le
opzioni. Tutto in Python puro (termios + sequenze ANSI), senza dipendenze.
"""

from __future__ import annotations

import contextlib
import io
import os
import select
import shlex
import shutil
import sys
import termios
import textwrap
import tty
from typing import List, Optional, Tuple

from . import __version__, ui
from .commands import COMMANDS

# --- aspetto -----------------------------------------------------------------

BANNER = [
    "██████╗ ███████╗██╗   ██╗██╗  ██╗██╗████████╗",
    "██╔══██╗██╔════╝██║   ██║██║ ██╔╝██║╚══██╔══╝",
    "██████╔╝█████╗  ██║   ██║█████╔╝ ██║   ██║   ",
    "██╔══██╗██╔══╝  ╚██╗ ██╔╝██╔═██╗ ██║   ██║   ",
    "██║  ██║███████╗ ╚████╔╝ ██║  ██╗██║   ██║   ",
    "╚═╝  ╚═╝╚══════╝  ╚═══╝  ╚═╝  ╚═╝╚═╝   ╚═╝   ",
]
BANNER_COLORS = ["51", "45", "39", "63", "99", "205"]
BANNER_WIDTH = max(len(row) for row in BANNER)

SHORT_LABELS = {
    "info": "hash, ELF, sicurezza",
    "security": "mitigazioni (checksec)",
    "sections": "sezioni ed entropia",
    "segments": "segmenti e permessi",
    "symbols": "simboli (.symtab/.dynsym)",
    "imports": "import e librerie NEEDED",
    "strings": "stringhe con offset",
    "hexdump": "vista esadecimale",
    "disasm": "disassemblaggio (objdump)",
    "decompile": "decompilazione (r2/rizin)",
    "gadgets": "gadget ROP",
    "trace": "traccia syscall (strace)",
    "patch": "modifica byte su copia",
    "report": "report Markdown / JSON",
    "doctor": "stato strumenti esterni",
}

USAGE_HINTS = {
    "default": "./programma [opzioni]",
    "trace": "./programma arg1 arg2",
    "patch": './programma --offset 0x10 --bytes "90 90"',
}

RESET = "\x1b[0m"
FOOTER_DASHBOARD = "  ↑/↓ muovi · Invio seleziona · 1-9 salto · q esci"
FOOTER_GRID = "  ↑/↓/←/→ muovi · Invio seleziona · 1-9 salto · q esci"
FOOTER_INPUT = "  Invio conferma · Esc annulla · Ctrl+U svuota · Backspace cancella"
FOOTER_OUTPUT = "  ↑/↓ scorri · PgSu/PgGiù pagina · Home/Fine · q o Invio torna al menu"


# --- utilità di stile ----------------------------------------------------------


def _style(
    text: str,
    *,
    fg: Optional[str] = None,
    bg: Optional[str] = None,
    bold: bool = False,
    dim: bool = False,
    color: bool = True,
) -> str:
    if not color:
        return text
    parts: list[str] = []
    if bold:
        parts.append("\x1b[1m")
    if dim:
        parts.append("\x1b[2m")
    if fg:
        parts.append(f"\x1b[38;5;{fg}m")
    if bg:
        parts.append(f"\x1b[48;5;{bg}m")
    if not parts:
        return text
    return "".join(parts) + text + RESET


def _selected(text: str, color: bool) -> str:
    if color:
        return "\x1b[1m\x1b[38;5;231m\x1b[48;5;24m" + text + RESET
    return "\x1b[7m" + text + RESET


def _fit(text: str, width: int) -> str:
    """Tronca il testo alla larghezza visibile indicata (aggiunge …)."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return "…"
    return text[: width - 1] + "…"


# --- dati del menu --------------------------------------------------------------


def menu_items() -> List[Tuple[str, str, str]]:
    """Ritorna [(nome, etichetta breve, descrizione), ...] per tutti i comandi."""
    out: List[Tuple[str, str, str]] = []
    for mod in COMMANDS:
        name = mod.NAME
        out.append((name, SHORT_LABELS.get(name, mod.HELP), mod.HELP))
    return out


# --- rendering ------------------------------------------------------------------


def _banner_lines(width: int, color: bool) -> List[str]:
    lines: List[str] = []
    if width >= BANNER_WIDTH + 2:
        for i, row in enumerate(BANNER):
            lines.append(_style("  " + row.rstrip(), fg=BANNER_COLORS[i], bold=True, color=color))
    else:
        lines.append(_style("  revkit", fg="51", bold=True, color=color))
    tagline = f"  reverse engineering toolkit · ELF · CTF · v{__version__}"
    lines.append(_style(_fit(tagline, width), dim=True, color=color))
    lines.append("")
    return lines


def _grid_layout(width: int, height: int, color: bool = True) -> bool:
    """True se il menu va disposto su due colonne (tutte le voci visibili)."""
    fixed = len(_banner_lines(width, color)) + 1 + 4  # banner + etichetta + descrizione/footer
    return width >= 72 and (height - fixed) >= 8


def render_dashboard(selected: int, width: int, height: int, color: bool = True) -> List[str]:
    """Rendering del dashboard principale: banner, menu, descrizione, footer."""
    items = menu_items()
    n = len(items)
    selected = max(0, min(n - 1, selected))
    width = max(40, width)
    height = max(12, height)

    body: List[str] = _banner_lines(width, color)
    body.append(_style("  COMANDI", dim=True, bold=True, color=color))
    grid = _grid_layout(width, height, color)

    if grid:
        rows_n = (n + 1) // 2
        col_w = (width - 2) // 2
        for r in range(rows_n):
            cells: List[str] = []
            for c in range(2):
                idx = c * rows_n + r
                if idx >= n:
                    cells.append(" " * col_w)
                    continue
                name, short, _help = items[idx]
                text = _fit(f"{name:<10} {short}", col_w - 2)
                if idx == selected:
                    cells.append(_selected("▸ " + text.ljust(col_w - 2), color))
                else:
                    cells.append("  " + text.ljust(col_w - 2))
            body.append("  " + cells[0] + cells[1])
    else:
        visible = max(1, min(n, height - len(body) - 4))
        start = 0 if selected < visible else selected - visible + 1
        start = min(start, max(0, n - visible))
        for idx in range(start, start + visible):
            name, short, _help = items[idx]
            text = _fit(f"{name:<10} {short}", width - 4)
            if idx == selected:
                body.append("  " + _selected("▸ " + text.ljust(width - 4), color))
            else:
                body.append("  " + "  " + text)

    # descrizione del comando selezionato (max 2 righe)
    desc = textwrap.wrap(items[selected][2], width=max(20, width - 4))[:2]
    body.append("")
    for i in range(2):
        if i < len(desc):
            body.append(_style("  " + desc[i], dim=True, color=color))
        else:
            body.append("")

    footer = FOOTER_GRID if grid else FOOTER_DASHBOARD
    return _compose(body, footer, width, height, color)


def render_input(
    cmd: str,
    buf: str,
    width: int,
    height: int,
    *,
    color: bool = True,
    hint: str = "",
    error: str = "",
) -> Tuple[List[str], int, int]:
    """Rendering della schermata di input. Ritorna (righe, riga_cursore, colonna_cursore)."""
    items = {name: (short, desc) for name, short, desc in menu_items()}
    short, desc = items.get(cmd, ("", cmd))
    width = max(40, width)
    height = max(12, height)

    lines: List[str] = _banner_lines(width, color)
    lines.append(_style(f"  {cmd}", fg="51", bold=True, color=color))
    for hl in textwrap.wrap(desc, width=max(20, width - 4))[:2]:
        lines.append(_style("  " + hl, dim=True, color=color))
    lines.append("")

    prefix = "  › "
    max_buf = max(10, width - len(prefix) - 1)
    shown = buf[-max_buf:] if len(buf) > max_buf else buf
    if buf:
        prompt_line = prefix + shown
    elif hint:
        prompt_line = prefix + _style(hint, dim=True, color=color)
    else:
        prompt_line = prefix
    lines.append(prompt_line)
    cursor_row = len(lines) - 1
    cursor_col = min(width - 1, len(prefix) + len(shown))

    if error:
        lines.append(_style("  " + _fit(error, max(10, width - 4)), fg="203", color=color))
    else:
        lines.append("")

    # footer in fondo allo schermo
    remaining = height - len(lines) - 1
    if remaining > 0:
        lines.extend([""] * remaining)
    lines.append(_style(_fit(FOOTER_INPUT, width), dim=True, color=color))
    if len(lines) > height:
        lines = lines[:height]
    return lines, cursor_row, cursor_col


def wrap_output(text: str, width: int) -> List[str]:
    """Spezza l'output in righe larghe al massimo ``width``."""
    width = max(20, width)
    result: List[str] = []
    for raw in text.splitlines():
        line = raw.expandtabs(8)
        if len(line) <= width:
            result.append(line)
            continue
        chunks = textwrap.wrap(
            line, width=width, replace_whitespace=False, drop_whitespace=False
        )
        result.extend(chunks or [""])
    return result


def render_output(
    title: str,
    text: str,
    top: int,
    width: int,
    height: int,
    color: bool = True,
    exit_code: int = 0,
) -> Tuple[List[str], int]:
    """Rendering del visualizzatore di output. Ritorna (righe, top corretto)."""
    width = max(40, width)
    height = max(10, height)
    visible = max(1, height - 4)
    wrapped = wrap_output(text, width - 4)
    max_top = max(0, len(wrapped) - visible)
    top = max(0, min(top, max_top))

    header_plain = f"  revkit {title}"
    if exit_code:
        header_plain += f"   [exit {exit_code}]"
    header = _style(_fit(header_plain, width), fg="51", bold=True, color=color)
    rule = _style("─" * width, dim=True, color=color)

    lines: List[str] = [header, rule]
    if not wrapped:
        body = [_style("  (nessun output)", dim=True, color=color)]
        body += [""] * (visible - 1)
    else:
        body = []
        for i in range(top, top + visible):
            body.append("  " + wrapped[i] if i < len(wrapped) else "")
    lines.extend(body)
    lines.append("")
    lines.append(_style(_fit(FOOTER_OUTPUT, width), dim=True, color=color))
    return lines[:height], top


def render_wait(cmd: str, width: int, height: int, color: bool = True) -> List[str]:
    """Schermata mostrata mentre un comando è in esecuzione."""
    body: List[str] = _banner_lines(max(40, width), color)
    body.append("")
    body.append(_style(f"  Esecuzione di revkit {cmd}…", fg="51", bold=True, color=color))
    return _compose(body, "", max(40, width), max(12, height), color)


def _compose(body: List[str], footer: str, width: int, height: int, color: bool) -> List[str]:
    """Aggiunge margine superiore, riempie fino in fondo e mette il footer in basso."""
    top = min(2, max(0, (height - len(body) - 1) // 3))
    lines: List[str] = [""] * top + body
    remaining = height - len(lines) - 1
    if remaining > 0:
        lines.extend([""] * remaining)
    lines.append(_style(_fit(footer, width), dim=True, color=color) if footer else "")
    if len(lines) > height:
        lines = lines[:height]
    return lines


# --- terminale, input ed esecuzione -----------------------------------------------


class _RawTerminal:
    """Schermo alternativo + modalità raw; ripristina tutto all'uscita."""

    def __init__(self) -> None:
        self.fd = sys.stdin.fileno()
        self.old_attrs = None

    def enter(self) -> None:
        self.old_attrs = termios.tcgetattr(self.fd)
        tty.setraw(self.fd)
        sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
        sys.stdout.flush()

    def leave(self) -> None:
        try:
            if self.old_attrs is not None:
                termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old_attrs)
        finally:
            sys.stdout.write("\x1b[?25h\x1b[0m\x1b[?1049l")
            sys.stdout.flush()

    def __enter__(self) -> "_RawTerminal":
        self.enter()
        return self

    def __exit__(self, *exc) -> bool:
        self.leave()
        return False


def _emit(lines: List[str], cursor: Optional[Tuple[int, int]] = None) -> None:
    """Disegna un frame completo; se cursor è dato, mostra il cursore lì."""
    chunks = ["\x1b[H"]
    for line in lines:
        chunks.append(line)
        chunks.append("\x1b[K\r\n")
    chunks.append("\x1b[J")
    if cursor is not None:
        row, col = cursor
        row = max(1, row + 1)
        col = max(1, col + 1)
        chunks.append(f"\x1b[{row};{col}H\x1b[?25h")
    else:
        chunks.append("\x1b[?25l")
    sys.stdout.write("".join(chunks))
    sys.stdout.flush()


def _term_size() -> Tuple[int, int]:
    try:
        size = os.get_terminal_size(sys.stdout.fileno())
        return size.columns, size.lines
    except OSError:
        size = shutil.get_terminal_size((80, 24))
        return size.columns, size.lines


def _read_key(fd: int) -> str:
    """Legge un tasto e lo traduce in un nome simbolico (up, enter, esc, ...)."""
    b = os.read(fd, 1)
    if not b:
        return "eof"

    if b == b"\x1b":
        seq = b""
        while True:
            ready, _, _ = select.select([fd], [], [], 0.03)
            if not ready:
                break
            nxt = os.read(fd, 1)
            if not nxt:
                break
            seq += nxt
            if seq[-1:].isalpha() or seq[-1:] == b"~":
                break
        s = seq.decode("latin-1")
        mapping = {
            "[A": "up", "OA": "up", "[B": "down", "OB": "down",
            "[C": "right", "OC": "right", "[D": "left", "OD": "left",
            "[H": "home", "OH": "home", "[F": "end", "OF": "end",
            "[1~": "home", "[7~": "home", "[4~": "end", "[8~": "end",
            "[5~": "pgup", "[6~": "pgdn", "[3~": "delete", "[2~": "insert",
        }
        if not s:
            return "esc"
        if s in mapping:
            return mapping[s]
        if s.startswith("[") or s.startswith("O"):
            return "unknown"
        return "esc"

    if b in (b"\r", b"\n"):
        return "enter"
    if b in (b"\x7f", b"\x08"):
        return "backspace"
    if b == b"\x03":
        return "ctrl-c"
    if b == b"\x15":
        return "ctrl-u"
    if b == b"\t":
        return "tab"
    if b[0] >= 0xC0:
        need = 1 if b[0] < 0xE0 else (2 if b[0] < 0xF0 else 3)
        rest = b""
        for _ in range(need):
            ready, _, _ = select.select([fd], [], [], 0.05)
            if not ready:
                break
            rest += os.read(fd, 1)
        try:
            return (b + rest).decode("utf-8")
        except UnicodeDecodeError:
            return ""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _execute(argv: List[str]) -> Tuple[int, str]:
    """Esegue un comando revkit in-process catturando stdout e stderr."""
    from . import cli

    out_buf, err_buf = io.StringIO(), io.StringIO()
    old_color = ui.color_enabled()
    ui.set_color(False)
    code = 0
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                code = int(cli.main(["--no-color", *argv]) or 0)
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    finally:
        ui.set_color(old_color)

    parts: List[str] = []
    out = out_buf.getvalue()
    err = err_buf.getvalue()
    if out:
        parts.append(out.rstrip("\n"))
    if err:
        parts.append(err.rstrip("\n"))
    return code, "\n".join(parts)


def _run_trace_live(term: _RawTerminal, tokens: List[str]) -> None:
    """trace usa sottoprocessi collegati al terminale: sospende la TUI e lo esegue dal vivo."""
    from . import cli

    term.leave()
    print()
    try:
        cli.main(["--no-color", "trace", "--", *tokens])
    finally:
        print()
        print("  Premi Invio per tornare al menu di revkit...")
        try:
            sys.stdin.readline()
        except KeyboardInterrupt:
            pass
        term.enter()


def _move_grid(selected: int, n: int, dr: int, dc: int) -> int:
    """Sposta la selezione nella griglia a 2 colonne (ordine per colonna)."""
    rows_n = (n + 1) // 2
    counts = (rows_n, n - rows_n)
    if selected < rows_n:
        col, pos = 0, selected
    else:
        col, pos = 1, selected - rows_n
    if dc:
        other = 1 - col
        if pos < counts[other]:
            col = other
    if dr:
        pos = (pos + dr) % counts[col]
    return col * rows_n + pos


class _State:
    def __init__(self) -> None:
        self.selected = 0
        self.last_file = ""
        self.buf = ""
        self.error = ""
        self.output = ""
        self.output_title = ""
        self.output_code = 0
        self.output_top = 0


def run() -> int:
    """Avvia la dashboard interattiva. Se non è un TTY stampa l'help e termina."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        from .cli import build_parser

        build_parser().print_help()
        return 0

    color = ui.detect_color(False)
    items = menu_items()
    n = len(items)
    state = _State()

    with _RawTerminal() as term:
        mode = "dashboard"
        while True:
            width, height = _term_size()
            grid = _grid_layout(width, height, color)

            if mode == "dashboard":
                _emit(render_dashboard(state.selected, width, height, color))
                key = _read_key(term.fd)
                if key in ("q", "esc", "ctrl-c", "eof"):
                    break
                if key in ("up", "k"):
                    state.selected = _move_grid(state.selected, n, -1, 0) if grid else (state.selected - 1) % n
                elif key in ("down", "j"):
                    state.selected = _move_grid(state.selected, n, 1, 0) if grid else (state.selected + 1) % n
                elif key in ("left", "h") and grid:
                    state.selected = _move_grid(state.selected, n, 0, 1)
                elif key in ("right", "l") and grid:
                    state.selected = _move_grid(state.selected, n, 0, 1)
                elif key in ("home", "g"):
                    state.selected = 0
                elif key in ("end", "G"):
                    state.selected = n - 1
                elif key == "pgup":
                    state.selected = max(0, state.selected - 8)
                elif key == "pgdn":
                    state.selected = min(n - 1, state.selected + 8)
                elif len(key) == 1 and key.isdigit() and key != "0":
                    idx = int(key) - 1
                    if idx < n:
                        state.selected = idx
                elif key == "enter":
                    cmd = items[state.selected][0]
                    if cmd == "doctor":
                        _emit(render_wait(cmd, width, height, color))
                        code, text = _execute([cmd])
                        state.output = text
                        state.output_title = "doctor"
                        state.output_code = code
                        state.output_top = 0
                        mode = "output"
                    else:
                        state.buf = "" if cmd == "trace" else state.last_file
                        state.error = ""
                        mode = "input"
                continue

            if mode == "input":
                cmd = items[state.selected][0]
                hint = USAGE_HINTS.get(cmd, USAGE_HINTS["default"])
                lines, crow, ccol = render_input(
                    cmd, state.buf, width, height, color=color, hint=hint, error=state.error
                )
                _emit(lines, cursor=(crow, ccol))
                key = _read_key(term.fd)
                if key in ("ctrl-c", "eof"):
                    break
                if key == "esc":
                    state.error = ""
                    state.buf = ""
                    mode = "dashboard"
                    continue
                if key == "enter":
                    raw = state.buf.strip()
                    if not raw:
                        state.error = "Inserisci un valore, oppure premi Esc per annullare."
                        continue
                    try:
                        tokens = shlex.split(raw)
                    except ValueError as exc:
                        state.error = f"Argomenti non validi: {exc}"
                        continue
                    if not tokens:
                        state.error = "Inserisci un valore, oppure premi Esc per annullare."
                        continue
                    state.error = ""
                    if cmd == "trace":
                        _run_trace_live(term, tokens)
                        mode = "dashboard"
                        continue
                    state.last_file = tokens[0]
                    _emit(render_wait(cmd, width, height, color))
                    code, text = _execute([cmd, *tokens])
                    state.output = text
                    state.output_title = f"{cmd}  ›  {' '.join(tokens)}"
                    state.output_code = code
                    state.output_top = 0
                    mode = "output"
                    continue
                if key == "backspace":
                    state.buf = state.buf[:-1]
                elif key == "ctrl-u":
                    state.buf = ""
                elif key == "tab":
                    pass
                elif len(key) == 1 and key.isprintable():
                    state.buf += key
                state.error = ""
                continue

            # modalità visualizzatore di output
            visible = max(1, height - 4)
            total = len(wrap_output(state.output, width - 4))
            max_top = max(0, total - visible)
            lines, state.output_top = render_output(
                state.output_title,
                state.output,
                state.output_top,
                width,
                height,
                color=color,
                exit_code=state.output_code,
            )
            _emit(lines)
            key = _read_key(term.fd)
            if key in ("ctrl-c", "eof"):
                break
            if key in ("q", "esc", "enter"):
                mode = "dashboard"
            elif key in ("up", "k"):
                state.output_top = max(0, state.output_top - 1)
            elif key in ("down", "j"):
                state.output_top = min(max_top, state.output_top + 1)
            elif key == "pgup":
                state.output_top = max(0, state.output_top - visible)
            elif key == "pgdn":
                state.output_top = min(max_top, state.output_top + visible)
            elif key in ("home", "g"):
                state.output_top = 0
            elif key in ("end", "G"):
                state.output_top = max_top
            continue

    return 0

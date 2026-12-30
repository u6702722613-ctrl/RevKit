"""Entry point della CLI revkit."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__, ui
from .commands import COMMANDS
from .errors import RevkitError

EPILOG = """esempi:
  revkit                      # apre la dashboard interattiva
  revkit info ./programma
  revkit security ./programma --json
  revkit strings ./programma --grep flag
  revkit disasm ./programma --func main
  revkit trace -- ./programma arg1
  revkit hexdump ./programma --offset 0x1000 --length 128
  revkit report ./programma -o report.md

Strumenti esterni opzionali: esegui 'revkit doctor' per vedere cosa manca.
"""


def build_parser() -> argparse.ArgumentParser:
    # --no-color è accettato sia prima sia dopo il nome del comando
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="disabilita i colori ANSI")

    parser = argparse.ArgumentParser(
        prog="revkit",
        description="Toolkit da terminale per il reverse engineering di binari ELF (CTF / studio).",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"revkit {__version__}")
    parser.add_argument("--no-color", action="store_true", help="disabilita i colori ANSI")

    sub = parser.add_subparsers(dest="command", metavar="<comando>", title="comandi")
    for mod in COMMANDS:
        p = sub.add_parser(
            mod.NAME,
            help=mod.HELP,
            description=mod.DESCRIPTION or mod.HELP,
            formatter_class=argparse.RawDescriptionHelpFormatter,
            parents=[common],
        )
        mod.add_arguments(p)
        p.set_defaults(_func=mod.run)
    return parser


def _flush_stdout() -> None:
    try:
        sys.stdout.flush()
    except (BrokenPipeError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui.set_color(ui.detect_color(getattr(args, "no_color", False)))

    func = getattr(args, "_func", None)
    if func is None:
        # senza argomenti: dashboard interattiva se siamo in un terminale,
        # altrimenti (es. output rediretto) stampa l'help classico.
        if sys.stdin.isatty() and sys.stdout.isatty():
            from . import tui

            return tui.run()
        parser.print_help()
        return 0

    try:
        code = func(args)
        _flush_stdout()
        return int(code or 0)
    except RevkitError as exc:
        _flush_stdout()
        ui.error(str(exc))
        if exc.hint:
            ui.hint(exc.hint)
        return 1
    except BrokenPipeError:
        # es. `revkit strings file | head`: chiudi senza traceback
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())

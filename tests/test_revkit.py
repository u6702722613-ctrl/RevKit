"""Test di revkit (solo libreria standard: unittest).

Esegui con:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from revkit import hexfmt, runner, tui, ui  # noqa: E402
from revkit.commands import COMMANDS  # noqa: E402
from revkit.commands.decompile import resolve_symbol_address  # noqa: E402
from revkit.commands.disasm import extract_function  # noqa: E402
from revkit.commands.patch import parse_hex_bytes  # noqa: E402
from revkit.commands.strings import _scan_python, collect_strings  # noqa: E402
from revkit.elf import ELF, ElfError, entropy  # noqa: E402
from revkit.errors import RevkitError  # noqa: E402

SAMPLE_C = r"""
#include <stdio.h>
#include <string.h>

static char buffer[64];

int check(const char *input) {
    return strcmp(input, "s3gr3t0") == 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        printf("Uso: %s <password>\n", argv[0]);
        return 1;
    }
    strcpy(buffer, argv[1]);
    if (check(buffer)) {
        puts("Accesso consentito!");
        return 0;
    }
    puts("Accesso negato.");
    return 1;
}
"""


class PureUnitTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(entropy(b"ab"), 1.0)
        self.assertAlmostEqual(entropy(bytes(range(256))), 8.0, places=6)

    def test_parse_hex_bytes(self):
        self.assertEqual(parse_hex_bytes("90 90"), b"\x90\x90")
        self.assertEqual(parse_hex_bytes("9090"), b"\x90\x90")
        self.assertEqual(parse_hex_bytes("0x90,0x90"), b"\x90\x90")
        self.assertEqual(parse_hex_bytes("\\x90\\x90"), b"\x90\x90")
        self.assertEqual(parse_hex_bytes("c3"), b"\xc3")
        for bad in ("", "  ", "9", "zz", "9g"):
            with self.assertRaises(RevkitError):
                parse_hex_bytes(bad)

    def test_parse_int_helper(self):
        from revkit.commands.common import parse_int

        self.assertEqual(parse_int("0x10"), 16)
        self.assertEqual(parse_int("42"), 42)
        with self.assertRaises(RevkitError):
            parse_int("nope")

    def test_hexdump_plain(self):
        lines = hexfmt.hexdump_lines(b"Hello\x00World\n", base_offset=0, width=8)
        self.assertEqual(len(lines), 2)
        # con width=8 il separatore centrale cade dopo 4 byte
        self.assertTrue(lines[0].startswith("00000000  48 65 6c 6c  6f 00 57 6f"))
        self.assertTrue(lines[0].endswith("Hello.Wo"))
        self.assertTrue(lines[1].startswith("00000008  72 6c 64 0a"))
        self.assertTrue(lines[1].endswith("rld."))
        for line in lines:
            self.assertEqual(line, line.rstrip(), "niente spazi finali")

    def test_hexdump_base_offset(self):
        lines = hexfmt.hexdump_lines(b"ABCD", base_offset=0x10, width=16)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("00000010  41 42 43 44"))
        self.assertTrue(lines[0].endswith("ABCD"))

    def test_hexdump_empty(self):
        self.assertEqual(hexfmt.hexdump_lines(b""), [])

    def test_scan_python(self):
        data = b"\x00\x01hello\x00world!\x00\x02ab\x00"
        found = _scan_python(data, 4)
        self.assertEqual([s for _, s in found], ["hello", "world!"])
        self.assertEqual(found[0][0], 2)

    def test_collect_strings_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob.bin"
            path.write_bytes(b"\x00\xffflag{questo_e_un_test}\x00\x00")
            with mock.patch("revkit.runner.which", return_value=None):
                items = collect_strings(path, min_len=4)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["string"], "flag{questo_e_un_test}")
            self.assertEqual(items[0]["offset"], 2)
            with mock.patch("revkit.runner.which", return_value=None):
                items = collect_strings(path, min_len=4, grep="FLAG", case_sensitive=True)
            self.assertEqual(items, [])
            with mock.patch("revkit.runner.which", return_value=None):
                items = collect_strings(path, min_len=4, grep="FLAG")
            self.assertEqual(len(items), 1)

    def test_extract_function(self):
        fake = "\n".join(
            [
                "/tmp/x:     formato del file elf64-x86-64",
                "",
                "Disassemblamento della sezione .init:",
                "",
                "Disassemblamento della sezione .text:",
                "",
                "0000000000401210 <check>:",
                "  401210:\tf3 0f 1e fa          \tendbr64",
                "  401214:\tc3                   \tret",
                "",
                "Disassemblamento della sezione .fini:",
                "",
            ]
        )
        block = extract_function(fake, "check")
        self.assertEqual(len(block.splitlines()), 3)
        self.assertIn("<check>:", block)
        self.assertIn("endbr64", block)
        self.assertNotIn("fini", block)
        self.assertEqual(extract_function(fake, "missing"), "")

    def test_runner_missing_tool(self):
        with self.assertRaises(RevkitError) as ctx:
            runner.require_tool("strumento-che-non-esiste-mai-xyz")
        self.assertIsNone(ctx.exception.hint)  # tool sconosciuto: nessun hint
        self.assertIn("non trovato", str(ctx.exception))
        self.assertIn("binutils", runner.hint_for("objdump"))
        self.assertIn("pipx install", runner.hint_for("ROPgadget"))


def run_cli(*args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    env["TERM"] = "dumb"
    return subprocess.run(
        [sys.executable, "-m", "revkit", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def strace_works() -> bool:
    if not runner.which("strace"):
        return False
    proc = subprocess.run(
        ["strace", "-e", "trace=exit_group", "/bin/true"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def r2_available() -> bool:
    return any(shutil.which(t) for t in ("r2", "radare2", "rizin"))


@unittest.skipUnless(shutil.which("gcc"), "gcc non disponibile: test sui binari compilati saltati")
class CompiledBinaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ui.set_color(False)
        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls._tmp.name)
        src = cls.dir / "sample.c"
        src.write_text(SAMPLE_C, encoding="utf-8")
        cls.src = src

        cls.hard = cls.dir / "sample_hard"
        cls.weak = cls.dir / "sample_weak"
        cls.lib = cls.dir / "libsample.so"

        cls._gcc(
            ["-O2", "-fstack-protector-all", "-D_FORTIFY_SOURCE=2", "-fPIE", "-pie",
             "-Wl,-z,relro,-z,now", "-o", str(cls.hard), str(src)]
        )
        cls._gcc(
            ["-O2", "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-no-pie",
             "-Wl,-z,norelro", "-o", str(cls.weak), str(src)]
        )
        cls._gcc(
            ["-O2", "-shared", "-fPIC", "-Wl,-soname,libsample.so.1",
             "-Wl,-rpath,/opt/revkit", "-o", str(cls.lib), str(src)]
        )

        cls.elf_hard = ELF(cls.hard)
        cls.elf_weak = ELF(cls.weak)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    @classmethod
    def _gcc(cls, args: list[str]) -> None:
        proc = subprocess.run(["gcc", *args], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise unittest.SkipTest(f"compilazione fallita: {proc.stderr.strip()}")

    # -- parser ELF ------------------------------------------------------------

    def test_header(self):
        elf = self.elf_hard
        self.assertEqual(elf.bits, 64)
        self.assertTrue(elf.is64)
        self.assertEqual(elf.endian_name, "little")
        self.assertEqual(elf.type_name, "DYN")
        self.assertEqual(elf.machine_name, "x86-64")
        self.assertNotEqual(elf.e_entry, 0)
        self.assertIsNotNone(elf.interp)
        self.assertIn("ld-linux", elf.interp)
        self.assertIn("libc.so.6", elf.needed)

    def test_non_elf_rejected(self):
        bogus = self.dir / "non_elf.txt"
        bogus.write_text("ciao", encoding="utf-8")
        with self.assertRaises(ElfError):
            ELF(bogus)

    def test_resolve_symbol_address(self):
        syms = {s.name: s for s in self.elf_weak.symbols if s.defined}
        check = syms["check"]
        self.assertEqual(resolve_symbol_address(self.elf_weak, "check"), check.value)
        self.assertEqual(resolve_symbol_address(self.elf_weak, "sym.check"), check.value)
        self.assertIsNone(resolve_symbol_address(self.elf_weak, "non_esiste_xyz"))
        # simbolo dinamico in una libreria condivisa (indirizzi relativi alla base)
        lib = ELF(self.lib)
        dyn = {s.name: s for s in lib.dynsym if s.defined and s.name}
        self.assertTrue(dyn)
        name = next(iter(dyn))
        self.assertEqual(resolve_symbol_address(lib, name), dyn[name].value)

    def test_sections_and_segments(self):
        elf = self.elf_hard
        names = [s.name for s in elf.sections]
        self.assertIn(".text", names)
        self.assertIn(".dynsym", names)
        self.assertIn(".symtab", names)
        text = elf.section(".text")
        self.assertIsNotNone(text)
        self.assertEqual(text.type_name, "PROGBITS")
        self.assertIn("X", text.flags_str)
        ent = elf.section_entropy(text)
        self.assertIsNotNone(ent)
        self.assertGreaterEqual(ent, 0.0)
        self.assertLessEqual(ent, 8.0)
        bss = elf.section(".bss")
        if bss is not None:
            self.assertIsNone(elf.section_entropy(bss))

        types = [s.type_name for s in elf.segments]
        self.assertIn("LOAD", types)
        self.assertIn("GNU_STACK", types)
        self.assertIn("DYNAMIC", types)

        # vaddr -> offset coerente con .text
        off = elf.vaddr_to_offset(text.addr)
        self.assertEqual(off, text.offset)

    def test_security_hard(self):
        sec = self.elf_hard.security()
        self.assertEqual(sec.relro, "Full")
        self.assertTrue(sec.canary)
        self.assertTrue(sec.nx)
        self.assertTrue(sec.pie)
        self.assertEqual(sec.pie_type, "PIE")
        self.assertTrue(sec.fortify)
        self.assertFalse(sec.stripped)
        self.assertFalse(sec.static)
        self.assertEqual(sec.rpath, ())
        self.assertEqual(sec.runpath, ())

    def test_security_weak(self):
        sec = self.elf_weak.security()
        self.assertEqual(sec.relro, "No")
        self.assertFalse(sec.canary)
        self.assertTrue(sec.nx)
        self.assertFalse(sec.pie)
        self.assertEqual(sec.pie_type, "EXEC")
        self.assertFalse(sec.fortify)
        self.assertFalse(sec.stripped)

    def test_shared_library(self):
        elf = ELF(self.lib)
        sec = elf.security()
        self.assertEqual(sec.pie_type, "DSO")
        self.assertTrue(sec.pie)
        self.assertIsNone(elf.interp)
        self.assertEqual(elf.soname, "libsample.so.1")
        self.assertIn("/opt/revkit", sec.runpath + sec.rpath)

    def test_symbols(self):
        syms = {s.name: s for s in self.elf_hard.symbols}
        self.assertIn("main", syms)
        self.assertIn("check", syms)
        self.assertEqual(syms["main"].type_name, "FUNC")
        self.assertEqual(syms["main"].bind_name, "GLOBAL")
        self.assertTrue(syms["main"].defined)
        self.assertGreater(syms["main"].value, 0)

    def test_imports(self):
        names = {s.name for s in self.elf_hard.imports}
        self.assertIn("strcmp", names)
        self.assertIn("puts", names)
        self.assertIn("__stack_chk_fail", names)
        self.assertIn("__strcpy_chk", names)
        for sym in self.elf_hard.imports:
            self.assertFalse(sym.defined)

    # -- CLI: analisi statica ----------------------------------------------------

    def test_cli_info_json(self):
        proc = run_cli("info", str(self.hard), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["elf"]["class"], "64-bit")
        self.assertTrue(data["security"]["pie"])
        self.assertTrue(data["security"]["canary"])
        self.assertIn("libc.so.6", data["needed"])
        self.assertEqual(len(data["hashes"]["sha256"]), 64)
        self.assertEqual(data["size"], self.hard.stat().st_size)

    def test_cli_info_text(self):
        proc = run_cli("info", str(self.hard))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("revkit · info", proc.stdout)
        self.assertIn("RELRO", proc.stdout)
        self.assertIn("Sicurezza", proc.stdout)
        self.assertIn("libc.so.6", proc.stdout)

    def test_cli_no_color(self):
        proc = run_cli("info", str(self.hard), "--no-color")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("\x1b[", proc.stdout)
        proc2 = run_cli("--no-color", "security", str(self.hard))
        self.assertEqual(proc2.returncode, 0, proc2.stderr)

    def test_cli_security_json(self):
        proc = run_cli("security", str(self.weak), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sec = json.loads(proc.stdout)["security"]
        self.assertEqual(sec["relro"], "No")
        self.assertFalse(sec["canary"])
        self.assertFalse(sec["pie"])
        self.assertFalse(sec["fortify"])
        self.assertTrue(sec["nx"])

    def test_cli_security_text(self):
        proc = run_cli("security", str(self.hard))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Mitigazione", proc.stdout)
        self.assertIn("Full", proc.stdout)

    def test_cli_sections_json(self):
        proc = run_cli("sections", str(self.hard), "--json", "--filter", "text")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        secs = json.loads(proc.stdout)["sections"]
        self.assertTrue(secs)
        self.assertTrue(all("text" in s["name"] for s in secs))
        self.assertIn(".text", [s["name"] for s in secs])
        text = next(s for s in secs if s["name"] == ".text")
        self.assertIn("X", text["flags"])
        self.assertIsInstance(text["entropy"], float)

    def test_cli_sections_sort_entropy(self):
        proc = run_cli("sections", str(self.hard), "--json", "--sort", "entropy")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        secs = json.loads(proc.stdout)["sections"]
        values = [s["entropy"] for s in secs if s["entropy"] is not None]
        self.assertEqual(values, sorted(values, reverse=True))

    def test_cli_segments_json(self):
        proc = run_cli("segments", str(self.hard), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        segs = json.loads(proc.stdout)["segments"]
        types = [s["type"] for s in segs]
        self.assertIn("LOAD", types)
        self.assertIn("GNU_STACK", types)
        load = next(s for s in segs if s["type"] == "LOAD")
        for key in ("offset", "vaddr", "filesz", "memsz", "flags", "align"):
            self.assertIn(key, load)

    def test_cli_symbols_json(self):
        proc = run_cli("symbols", str(self.hard), "--json", "--filter", "main")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["source"], ".symtab")
        names = [s["name"] for s in data["symbols"]]
        self.assertIn("main", names)
        main = next(s for s in data["symbols"] if s["name"] == "main")
        self.assertEqual(main["type"], "FUNC")
        self.assertEqual(main["bind"], "GLOBAL")
        self.assertTrue(main["defined"])
        self.assertGreater(main["value"], 0)

    def test_cli_symbols_limit_and_sort(self):
        proc = run_cli("symbols", str(self.hard), "--json", "--limit", "5")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(len(data["symbols"]), 5)
        self.assertGreaterEqual(data["total"], 5)
        proc = run_cli("symbols", str(self.hard), "--json", "--dynamic", "--filter", "puts")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["source"], ".dynsym")
        self.assertIn("puts", [s["name"] for s in data["symbols"]])

    def test_cli_imports_json(self):
        proc = run_cli("imports", str(self.hard), "--json", "--filter", "strcmp")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn("libc.so.6", data["needed"])
        self.assertEqual([i["name"] for i in data["imports"]], ["strcmp"])

    def test_cli_strings_json(self):
        proc = run_cli("strings", str(self.hard), "--json", "--grep", "s3gr3t0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["count"], 1)
        item = data["strings"][0]
        self.assertEqual(item["string"], "s3gr3t0")
        self.assertEqual(self.hard.read_bytes()[item["offset"] : item["offset"] + 7], b"s3gr3t0")

    def test_cli_hexdump(self):
        proc = run_cli("hexdump", str(self.hard), "--offset", "0", "--length", "16")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("00000000  7f 45 4c 46"))
        self.assertTrue(lines[0].endswith(".ELF............"))

    def test_cli_hexdump_errors(self):
        proc = run_cli("hexdump", str(self.hard), "--offset", "0xffffff")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("oltre la fine", proc.stderr)

    def test_cli_report_markdown_and_json(self):
        out_file = self.dir / "report.md"
        proc = run_cli("report", str(self.hard), "--with-strings", "--with-symbols", "-o", str(out_file))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        text = out_file.read_text(encoding="utf-8")
        for heading in ("# Report revkit", "## Panoramica", "## ELF", "## Sicurezza",
                        "## Sezioni", "## Segmenti", "## Import", "## Stringhe", "## Simboli"):
            self.assertIn(heading, text)
        self.assertIn("Accesso consentito!", text)

        proc = run_cli("report", str(self.weak), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertFalse(data["security"]["pie"])
        self.assertIn("sections", data)
        self.assertIn("segments", data)
        self.assertIn("imports", data)

    def test_cli_patch_copy_and_in_place(self):
        src = self.dir / "patch_me.bin"
        src.write_bytes(bytes(range(64)))
        out = self.dir / "patch_out.bin"

        proc = run_cli("patch", str(src), "--offset", "0x10", "--bytes", "aa bb cc", "-o", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(src.read_bytes(), bytes(range(64)), "l'originale non va toccato")
        self.assertEqual(out.read_bytes()[0x10:0x13], b"\xaa\xbb\xcc")

        default_out = self.dir / "patch_me.bin.patched"
        proc = run_cli("patch", str(src), "--offset", "0x10", "--bytes", "\\xaa\\xbb")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(default_out.exists())
        self.assertEqual(default_out.read_bytes()[0x10:0x12], b"\xaa\xbb")

        proc = run_cli("patch", str(src), "--offset", "0", "--bytes", "ff", "--in-place")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(src.read_bytes()[0], 0xFF)

    def test_cli_patch_errors(self):
        src = self.dir / "patch_err.bin"
        src.write_bytes(b"\x00" * 8)
        proc = run_cli("patch", str(src), "--offset", "100", "--bytes", "90")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("eccede", proc.stderr)
        proc = run_cli("patch", str(src), "--offset", "0", "--bytes", "zz")
        self.assertEqual(proc.returncode, 1)
        proc = run_cli("patch", str(src), "--offset", "0", "--bytes", "90", "-o", str(src))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("coincide", proc.stderr)
        self.assertEqual(src.read_bytes(), b"\x00" * 8)

    def test_cli_errors(self):
        bogus = self.dir / "davvero_non_elf.txt"
        bogus.write_text("ciao", encoding="utf-8")
        proc = run_cli("info", str(bogus))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("non è un file ELF", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        proc = run_cli("security", str(self.dir / "manca.bin"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("file non trovato", proc.stderr)

        proc = run_cli("trace")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("specifica il comando", proc.stderr)

    def test_cli_doctor_and_help(self):
        proc = run_cli("doctor")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Strumento", proc.stdout)
        self.assertIn("objdump", proc.stdout)

        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        for name in ("info", "security", "sections", "symbols", "disasm", "trace", "patch", "report", "doctor"):
            self.assertIn(name, proc.stdout)

    # -- CLI: strumenti esterni ---------------------------------------------------

    def test_cli_strings_fallback_without_tools(self):
        env = dict(os.environ, NO_COLOR="1", TERM="dumb", PATH="/nonexistent")
        proc = subprocess.run(
            [sys.executable, "-m", "revkit", "strings", str(self.hard), "--grep", "Accesso", "--json"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertGreaterEqual(data["count"], 2)
        self.assertTrue(any("Accesso consentito!" in s["string"] for s in data["strings"]))

    @unittest.skipUnless(shutil.which("objdump"), "objdump non disponibile")
    def test_cli_disasm_func(self):
        proc = run_cli("disasm", str(self.weak), "--func", "check")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertIn("<check>:", lines[0])
        self.assertTrue(any("ret" in line for line in lines))
        self.assertNotIn("Disassemblamento", proc.stdout)
        # sintassi Intel di default
        self.assertIn("eax", proc.stdout)

    @unittest.skipUnless(shutil.which("objdump"), "objdump non disponibile")
    def test_cli_disasm_att_and_errors(self):
        proc = run_cli("disasm", str(self.weak), "--func", "check", "--att")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("%eax", proc.stdout)

        proc = run_cli("disasm", str(self.weak), "--func", "funzione_inesistente")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("non trovata", proc.stderr)

        proc = run_cli("disasm", str(self.weak), "--func", "main", "--start", "0x401000")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("non entrambi", proc.stderr)

    @unittest.skipUnless(shutil.which("objdump"), "objdump non disponibile")
    def test_cli_disasm_range(self):
        syms = {s.name: s for s in self.elf_weak.symbols}
        check = syms["check"]
        proc = run_cli(
            "disasm", str(self.weak),
            "--start", hex(check.value),
            "--stop", hex(check.value + check.size),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ret", proc.stdout)

    @unittest.skipUnless(r2_available(), "radare2/rizin non disponibile")
    def test_cli_decompile_symbol_and_address(self):
        syms = {s.name: s for s in self.elf_weak.symbols}
        check = syms["check"]

        for func in ("check", "sym.check", hex(check.value)):
            with self.subTest(func=func):
                proc = run_cli("decompile", str(self.weak), func, timeout=180)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("sym.check", proc.stdout)
                self.assertNotIn("int entry0", proc.stdout)

    @unittest.skipUnless(r2_available(), "radare2/rizin non disponibile")
    def test_cli_decompile_unknown_function(self):
        proc = run_cli("decompile", str(self.weak), "funzione_inesistente_xyz", timeout=180)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("non trovata", proc.stderr)
        self.assertNotIn("int entry0", proc.stdout)

    @unittest.skipUnless(strace_works(), "strace non funziona in questo ambiente (ptrace?)")
    def test_cli_trace(self):
        proc = run_cli("trace", "-e", "trace=write", "--", "/bin/echo", "ciao-revkit")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # strace scrive il tracciato su stderr, l'output del programma su stdout
        self.assertIn("write(1, \"ciao-revkit", proc.stderr)
        self.assertIn("ciao-revkit", proc.stdout)

    @unittest.skipUnless(strace_works(), "strace non funziona in questo ambiente (ptrace?)")
    def test_cli_trace_output_file(self):
        log = self.dir / "trace.log"
        proc = run_cli("trace", "-e", "trace=exit_group", "-o", str(log), "--", "/bin/true")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(log.exists())
        self.assertIn("exit_group", log.read_text(encoding="utf-8", errors="replace"))

    @unittest.skipUnless(strace_works(), "strace non funziona in questo ambiente (ptrace?)")
    def test_cli_trace_propagates_exit_code(self):
        proc = run_cli("trace", "-e", "trace=exit_group", "--", "/bin/sh", "-c", "exit 7")
        self.assertEqual(proc.returncode, 7)


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _plain(lines: list[str]) -> list[str]:
    return [ANSI_RE.sub("", line).replace("\r", "") for line in lines]


class TuiRenderTests(unittest.TestCase):
    """Test unitari del rendering della dashboard (senza terminale)."""

    def test_dashboard_full_screen(self):
        lines = tui.render_dashboard(0, 80, 24, color=False)
        self.assertEqual(len(lines), 24)
        plain = _plain(lines)
        joined = "\n".join(plain)
        self.assertIn("██████╗", joined)
        for name in (m.NAME for m in COMMANDS):
            self.assertIn(name, joined)
        self.assertIn("▸ info", joined)
        self.assertTrue(plain[-1].startswith("  ↑/↓"))
        for line in plain:
            self.assertLessEqual(len(line.rstrip()), 80, line)

    def test_dashboard_color(self):
        raw = "\n".join(tui.render_dashboard(0, 80, 24, color=True))
        self.assertIn("\x1b[48;5;24m", raw)  # evidenziazione selezione
        self.assertIn("\x1b[38;5;51m", raw)  # gradiente banner
        plain = _plain(tui.render_dashboard(0, 80, 24, color=True))
        for line in plain:
            self.assertLessEqual(len(line.rstrip()), 80, line)

    def test_selection_marker_each_item(self):
        items = tui.menu_items()
        self.assertEqual([n for n, _, _ in items], [m.NAME for m in COMMANDS])
        for idx, (name, _short, _help) in enumerate(items):
            plain = _plain(tui.render_dashboard(idx, 80, 24, color=False))
            selected = [line for line in plain if "▸" in line]
            self.assertEqual(len(selected), 1, name)
            self.assertIn(f"▸ {name}", selected[0])

    def test_grid_vs_single_column(self):
        self.assertTrue(tui._grid_layout(80, 24, False))
        self.assertFalse(tui._grid_layout(60, 24, False))
        self.assertFalse(tui._grid_layout(80, 18, False))
        plain = _plain(tui.render_dashboard(14, 60, 20, color=False))
        self.assertEqual(len(plain), 20)
        joined = "\n".join(plain)
        self.assertIn("▸ doctor", joined)
        self.assertNotIn("▸ info", joined)  # fuori dalla finestra visibile (scroll)
        for line in plain:
            self.assertLessEqual(len(line.rstrip()), 60, line)

    def test_compact_banner_on_narrow_terminal(self):
        plain = _plain(tui.render_dashboard(0, 40, 20, color=False))
        joined = "\n".join(plain)
        self.assertIn("revkit", joined)
        self.assertNotIn("██████╗", joined)
        for line in plain:
            self.assertLessEqual(len(line.rstrip()), 40, line)

    def test_grid_navigation(self):
        n = len(tui.menu_items())
        self.assertEqual(tui._move_grid(0, n, 1, 0), 1)  # info -> security
        self.assertEqual(tui._move_grid(0, n, -1, 0), 7)  # wrap in colonna
        self.assertEqual(tui._move_grid(7, n, 1, 0), 0)
        self.assertEqual(tui._move_grid(0, n, 0, 1), 8)  # info -> disasm
        self.assertEqual(tui._move_grid(8, n, 0, 1), 0)
        self.assertEqual(tui._move_grid(8, n, 1, 0), 9)
        self.assertEqual(tui._move_grid(8, n, -1, 0), 14)  # wrap colonna destra
        self.assertEqual(tui._move_grid(14, n, 1, 0), 8)
        self.assertEqual(tui._move_grid(14, n, 0, 1), 6)  # doctor -> patch

    def test_render_input(self):
        lines, row, col = tui.render_input(
            "info", "", 80, 24, color=False, hint="./programma [opzioni]"
        )
        self.assertEqual(len(lines), 24)
        plain = _plain(lines)
        self.assertIn("  info", plain)
        self.assertIn("./programma [opzioni]", plain[row])
        self.assertEqual(col, 4)
        for line in plain:
            self.assertLessEqual(len(line), 80, line)

        buf = "/tmp/x --json"
        lines, row, col = tui.render_input("info", buf, 80, 24, color=False, error="errore di prova")
        plain = _plain(lines)
        self.assertIn(buf, plain[row])
        self.assertEqual(col, 4 + len(buf))
        self.assertIn("errore di prova", "\n".join(plain))

        lines, row, col = tui.render_input("info", "x" * 200, 60, 20, color=False)
        self.assertEqual(len(lines), 20)
        self.assertLess(col, 60)

    def test_render_output_and_scroll(self):
        text = "\n".join(f"riga {i}" for i in range(100))
        lines, top = tui.render_output("info  ›  file", text, 0, 80, 24, color=False)
        self.assertEqual(len(lines), 24)
        self.assertEqual(top, 0)
        plain = _plain(lines)
        self.assertIn("revkit info  ›  file", plain[0])
        self.assertIn("riga 0", "\n".join(plain))
        self.assertNotIn("riga 99", "\n".join(plain))

        lines, top = tui.render_output("info  ›  file", text, 9999, 80, 24, color=False)
        self.assertEqual(top, 80)
        self.assertIn("riga 99", "\n".join(_plain(lines)))

        lines, _ = tui.render_output("info › x", "", 0, 80, 24, color=False, exit_code=1)
        plain = _plain(lines)
        self.assertIn("[exit 1]", plain[0])
        self.assertIn("(nessun output)", "\n".join(plain))
        for line in plain:
            self.assertLessEqual(len(line.rstrip()), 80, line)

    def test_wrap_output(self):
        wrapped = tui.wrap_output("a" * 50 + "\n\ncorto", 20)
        self.assertEqual(wrapped[0], "a" * 20)
        self.assertEqual(wrapped[1], "a" * 20)
        self.assertEqual(wrapped[2], "a" * 10)
        self.assertEqual(wrapped[3], "")
        self.assertEqual(wrapped[4], "corto")

    def test_render_wait(self):
        lines = tui.render_wait("info", 80, 24, color=False)
        self.assertEqual(len(lines), 24)
        self.assertIn("Esecuzione di revkit info", "\n".join(_plain(lines)))


class TuiExecutionTests(unittest.TestCase):
    """Esecuzione in-process dei comandi dalla dashboard."""

    def test_execute_doctor(self):
        code, text = tui._execute(["doctor"])
        self.assertEqual(code, 0)
        self.assertIn("Strumento", text)

    def test_execute_error(self):
        code, text = tui._execute(["info", "/tmp/file-che-non-esiste-revkit"])
        self.assertEqual(code, 1)
        self.assertIn("file non trovato", text)

    def test_execute_bad_option(self):
        code, text = tui._execute(["info", "--opzione-inesistente"])
        self.assertEqual(code, 2)
        self.assertTrue(text.strip())

    def test_bare_revkit_non_tty_prints_help(self):
        proc = subprocess.run(
            [sys.executable, "-m", "revkit"],
            cwd=str(ROOT),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("usage: revkit", proc.stdout)
        self.assertIn("comandi", proc.stdout)


@unittest.skipUnless(sys.platform.startswith("linux"), "pty disponibile solo su Linux")
class TuiPtyTests(unittest.TestCase):
    """Test end-to-end della dashboard in uno pseudo-terminale."""

    @staticmethod
    def _drain(master: int, timeout: float = 0.5) -> bytes:
        out = b""
        end = time.time() + timeout
        while time.time() < end:
            ready, _, _ = select.select([master], [], [], 0.05)
            if not ready:
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        return out

    def _spawn(self, cols: int = 80, rows: int = 24):
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        env = dict(os.environ, TERM="xterm-256color")
        env.pop("NO_COLOR", None)
        proc = subprocess.Popen(
            [sys.executable, "-m", "revkit"],
            cwd=str(ROOT),
            env=env,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
        )
        os.close(slave)

        def cleanup():
            try:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)
            except Exception:
                pass
            try:
                os.close(master)
            except OSError:
                pass

        self.addCleanup(cleanup)
        return proc, master

    def test_dashboard_info_and_quit(self):
        proc, master = self._spawn()
        first = self._drain(master, 1.2).decode("utf-8", "replace")
        self.assertIn("\x1b[?1049h", first)
        plain = ANSI_RE.sub("", first)
        self.assertIn("██████╗", plain)
        for name in ("info", "security", "disasm", "decompile", "doctor"):
            self.assertIn(name, plain)

        # salto rapido con i numeri: 4 = segments, poi 1 = info
        os.write(master, b"4")
        frame = ANSI_RE.sub("", self._drain(master, 0.4).decode("utf-8", "replace"))
        self.assertIn("▸ segments", frame)
        os.write(master, b"1")
        frame = ANSI_RE.sub("", self._drain(master, 0.4).decode("utf-8", "replace"))
        self.assertIn("▸ info", frame)

        # Invio -> input -> percorso dell'interprete Python (è un ELF) -> Invio
        os.write(master, b"\r")
        frame = ANSI_RE.sub("", self._drain(master, 0.5).decode("utf-8", "replace"))
        self.assertIn("Invio conferma", frame)
        os.write(master, str(Path(sys.executable).resolve()).encode() + b"\r")
        out = ANSI_RE.sub("", self._drain(master, 2.5).decode("utf-8", "replace"))
        self.assertIn("revkit info", out)
        self.assertIn("revkit · info", out)

        # q torna al menu, q esce
        os.write(master, b"q")
        frame = ANSI_RE.sub("", self._drain(master, 0.5).decode("utf-8", "replace"))
        self.assertIn("COMANDI", frame)
        os.write(master, b"q")
        quit_out = self._drain(master, 0.7)
        rc = proc.wait(timeout=5)
        self.assertEqual(rc, 0)
        self.assertIn(b"\x1b[1049l", quit_out.replace(b"\x1b[?1049l", b"\x1b[1049l"))

    @unittest.skipUnless(strace_works(), "strace non funziona in questo ambiente")
    def test_dashboard_trace_live(self):
        proc, master = self._spawn()
        self._drain(master, 1.2)
        # da info: destra -> disasm, giù x3 -> trace
        os.write(master, b"\x1b[C")
        self._drain(master, 0.3)
        for _ in range(3):
            os.write(master, b"\x1b[B")
            last = self._drain(master, 0.3)
        frame = ANSI_RE.sub("", last.decode("utf-8", "replace"))
        self.assertIn("▸ trace", frame)

        os.write(master, b"\r")
        self._drain(master, 0.4)
        os.write(master, b"/bin/echo ciao-revkit\r")
        live = ANSI_RE.sub("", self._drain(master, 2.5).decode("utf-8", "replace"))
        self.assertIn("ciao-revkit", live)
        self.assertTrue("write(1" in live or "execve" in live)

        # Invio per tornare al menu
        os.write(master, b"\r")
        back = ANSI_RE.sub("", self._drain(master, 1.0).decode("utf-8", "replace"))
        self.assertIn("COMANDI", back)
        self.assertIn("▸ trace", back)
        os.write(master, b"q")
        self._drain(master, 0.7)
        self.assertEqual(proc.wait(timeout=5), 0)


if __name__ == "__main__":
    unittest.main()

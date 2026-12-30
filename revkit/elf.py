"""Parser ELF minimale, senza dipendenze esterne.

Supporta ELF a 32 e 64 bit, little e big endian. Espone header, sezioni,
segmenti, tabella dinamica, simboli e un controllo stile checksec delle
mitigazioni di sicurezza.

Riferimento: ELF gABI / System V ABI.
"""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from .errors import RevkitError

ELF_MAGIC = b"\x7fELF"

# --- header ---------------------------------------------------------------

ET_NONE, ET_REL, ET_EXEC, ET_DYN, ET_CORE = 0, 1, 2, 3, 4
TYPE_NAMES = {
    ET_NONE: "NONE",
    ET_REL: "REL",
    ET_EXEC: "EXEC",
    ET_DYN: "DYN",
    ET_CORE: "CORE",
}

MACHINES = {
    2: "SPARC",
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    22: "S/390",
    40: "ARM",
    42: "SuperH",
    43: "SPARCv9",
    50: "IA-64",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
    247: "BPF",
    258: "LoongArch",
}

# --- sezioni --------------------------------------------------------------

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11
SHT_INIT_ARRAY = 14
SHT_FINI_ARRAY = 15
SHT_PREINIT_ARRAY = 16
SHT_GROUP = 17
SHT_SYMTAB_SHNDX = 18
SHT_GNU_HASH = 0x6FFFFFF6
SHT_GNU_VERDEF = 0x6FFFFFFD
SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF

SECTION_TYPE_NAMES = {
    SHT_NULL: "NULL",
    SHT_PROGBITS: "PROGBITS",
    SHT_SYMTAB: "SYMTAB",
    SHT_STRTAB: "STRTAB",
    SHT_RELA: "RELA",
    SHT_HASH: "HASH",
    SHT_DYNAMIC: "DYNAMIC",
    SHT_NOTE: "NOTE",
    SHT_NOBITS: "NOBITS",
    SHT_REL: "REL",
    SHT_DYNSYM: "DYNSYM",
    SHT_INIT_ARRAY: "INIT_ARRAY",
    SHT_FINI_ARRAY: "FINI_ARRAY",
    SHT_PREINIT_ARRAY: "PREINIT_ARRAY",
    SHT_GROUP: "GROUP",
    SHT_SYMTAB_SHNDX: "SYMTAB_SHNDX",
    SHT_GNU_HASH: "GNU_HASH",
    SHT_GNU_VERDEF: "VERDEF",
    SHT_GNU_VERNEED: "VERNEED",
    SHT_GNU_VERSYM: "VERSYM",
}

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

# --- segmenti ---------------------------------------------------------------

PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_SHLIB = 5
PT_PHDR = 6
PT_TLS = 7
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553

SEGMENT_TYPE_NAMES = {
    PT_NULL: "NULL",
    PT_LOAD: "LOAD",
    PT_DYNAMIC: "DYNAMIC",
    PT_INTERP: "INTERP",
    PT_NOTE: "NOTE",
    PT_SHLIB: "SHLIB",
    PT_PHDR: "PHDR",
    PT_TLS: "TLS",
    PT_GNU_EH_FRAME: "GNU_EH_FRAME",
    PT_GNU_STACK: "GNU_STACK",
    PT_GNU_RELRO: "GNU_RELRO",
    PT_GNU_PROPERTY: "GNU_PROPERTY",
}

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# --- tabella dinamica -------------------------------------------------------

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1

# --- simboli ----------------------------------------------------------------

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2
STB_GNU_UNIQUE = 10

STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3
STT_FILE = 4
STT_COMMON = 5
STT_TLS = 6
STT_GNU_IFUNC = 10

BIND_NAMES = {
    STB_LOCAL: "LOCAL",
    STB_GLOBAL: "GLOBAL",
    STB_WEAK: "WEAK",
    STB_GNU_UNIQUE: "UNIQUE",
}

SYMBOL_TYPE_NAMES = {
    STT_NOTYPE: "NOTYPE",
    STT_OBJECT: "OBJECT",
    STT_FUNC: "FUNC",
    STT_SECTION: "SECTION",
    STT_FILE: "FILE",
    STT_COMMON: "COMMON",
    STT_TLS: "TLS",
    STT_GNU_IFUNC: "IFUNC",
}

VISIBILITY_NAMES = {
    0: "DEFAULT",
    1: "INTERNAL",
    2: "HIDDEN",
    3: "PROTECTED",
}

_FORTIFY_RE = re.compile(r"^__[A-Za-z0-9_]+_chk$")


class ElfError(RevkitError):
    """Il file non è un ELF valido o è troncato."""


# --- entropia ---------------------------------------------------------------


def entropy(data: bytes) -> float:
    """Entropia di Shannon in bit per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _cstr(blob: bytes, offset: int) -> str:
    """Legge una stringa C terminata da NUL dentro blob."""
    if not blob or offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\0", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


# --- modelli ----------------------------------------------------------------


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int

    @property
    def type_name(self) -> str:
        return SECTION_TYPE_NAMES.get(self.type, f"0x{self.type:x}")

    @property
    def flags_str(self) -> str:
        text = "".join(
            ch
            for bit, ch in ((SHF_ALLOC, "A"), (SHF_WRITE, "W"), (SHF_EXECINSTR, "X"))
            if self.flags & bit
        )
        return text or "-"

    @property
    def is_wx(self) -> bool:
        return bool((self.flags & SHF_WRITE) and (self.flags & SHF_EXECINSTR))


@dataclass(frozen=True)
class Segment:
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int

    @property
    def type_name(self) -> str:
        return SEGMENT_TYPE_NAMES.get(self.type, f"0x{self.type:x}")

    @property
    def flags_str(self) -> str:
        text = "".join(
            ch
            for bit, ch in ((PF_R, "R"), (PF_W, "W"), (PF_X, "X"))
            if self.flags & bit
        )
        return text or "-"

    @property
    def is_wx(self) -> bool:
        return bool((self.flags & PF_W) and (self.flags & PF_X))


@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    info: int
    other: int
    shndx: int

    @property
    def bind(self) -> int:
        return (self.info >> 4) & 0xF

    @property
    def type(self) -> int:
        return self.info & 0xF

    @property
    def bind_name(self) -> str:
        return BIND_NAMES.get(self.bind, f"BIND_{self.bind}")

    @property
    def type_name(self) -> str:
        return SYMBOL_TYPE_NAMES.get(self.type, f"TYPE_{self.type}")

    @property
    def visibility(self) -> str:
        return VISIBILITY_NAMES.get(self.other & 0x3, "DEFAULT")

    @property
    def defined(self) -> bool:
        return self.shndx != SHN_UNDEF

    @property
    def shndx_name(self) -> str:
        if self.shndx == SHN_UNDEF:
            return "UND"
        if self.shndx == SHN_ABS:
            return "ABS"
        if self.shndx == SHN_COMMON:
            return "COM"
        return str(self.shndx)


@dataclass(frozen=True)
class Security:
    relro: str  # "Full" | "Partial" | "No"
    canary: bool
    nx: bool | None
    pie: bool
    pie_type: str  # "PIE" | "DSO" | "EXEC" | altro
    fortify: bool
    rpath: tuple[str, ...]
    runpath: tuple[str, ...]
    stripped: bool
    static: bool


# --- parser -----------------------------------------------------------------


class ELF:
    """Rappresenta un file ELF caricato in memoria."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        try:
            self.data = self.path.read_bytes()
        except OSError as exc:
            raise ElfError(f"impossibile leggere {self.path}: {exc}") from exc

        self.sections: list[Section] = []
        self.segments: list[Segment] = []
        self.dynamic: list[tuple[int, int]] = []
        self.symbols: list[Symbol] = []  # da .symtab
        self.dynsym: list[Symbol] = []  # da .dynsym

        self._parse_header()
        self._parse_segments()
        self._parse_sections()
        self._parse_dynamic()
        self._parse_symbols()

    # -- header --------------------------------------------------------------

    def _parse_header(self) -> None:
        d = self.data
        if len(d) < 16 or d[:4] != ELF_MAGIC:
            raise ElfError("non è un file ELF (magic mancante)")
        self.ei_class = d[4]  # 1 = 32 bit, 2 = 64 bit
        self.ei_data = d[5]  # 1 = little, 2 = big
        if self.ei_class not in (1, 2):
            raise ElfError(f"classe ELF non valida: {self.ei_class}")
        if self.ei_data not in (1, 2):
            raise ElfError(f"endianness ELF non valida: {self.ei_data}")
        self.is64 = self.ei_class == 2
        self._endian = "<" if self.ei_data == 1 else ">"
        if self.is64:
            fmt = self._endian + "HHIQQQIHHHHHH"
        else:
            fmt = self._endian + "HHIIIIIHHHHHH"
        size = struct.calcsize(fmt)
        if len(d) < 16 + size:
            raise ElfError("header ELF troncato")
        (
            self.e_type,
            self.e_machine,
            self.e_version,
            self.e_entry,
            self.e_phoff,
            self.e_shoff,
            self.e_flags,
            self.e_ehsize,
            self.e_phentsize,
            self.e_phnum,
            self.e_shentsize,
            self.e_shnum,
            self.e_shstrndx,
        ) = struct.unpack_from(fmt, d, 16)

        # Numerazione estesa (gABI): i valori veri stanno nella sezione 0.
        if self.e_shoff and self.e_shentsize:
            sh0 = self._read_shdr(0)
            if sh0 is not None:
                if self.e_phnum == 0xFFFF:
                    self.e_phnum = sh0[7]  # sh_info
                if self.e_shnum == 0:
                    self.e_shnum = sh0[5]  # sh_size
                if self.e_shstrndx == 0xFFFF:
                    self.e_shstrndx = sh0[6]  # sh_link

    @property
    def bits(self) -> int:
        return 64 if self.is64 else 32

    @property
    def endian_name(self) -> str:
        return "little" if self.ei_data == 1 else "big"

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.e_type, f"0x{self.e_type:x}")

    @property
    def machine_name(self) -> str:
        return MACHINES.get(self.e_machine, f"EM_{self.e_machine}")

    # -- segmenti --------------------------------------------------------------

    def _parse_segments(self) -> None:
        d = self.data
        if not self.e_phoff or not self.e_phnum:
            return
        if self.is64:
            fmt = self._endian + "IIQQQQQQ"
            natural = 56
        else:
            fmt = self._endian + "IIIIIIII"
            natural = 32
        need = struct.calcsize(fmt)
        entsize = self.e_phentsize or natural
        if entsize < natural:
            return
        for i in range(self.e_phnum):
            off = self.e_phoff + i * entsize
            if off + need > len(d):
                break
            vals = struct.unpack_from(fmt, d, off)
            if self.is64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = vals
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = vals
            self.segments.append(
                Segment(p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)
            )

    def vaddr_to_offset(self, vaddr: int) -> int | None:
        """Converte un indirizzo virtuale in offset nel file (via PT_LOAD)."""
        for seg in self.segments:
            if seg.type == PT_LOAD and seg.vaddr <= vaddr < seg.vaddr + seg.filesz:
                return seg.offset + (vaddr - seg.vaddr)
        return None

    # -- sezioni ---------------------------------------------------------------

    def _read_shdr(self, index: int) -> tuple[int, ...] | None:
        d = self.data
        if not self.e_shoff or not self.e_shentsize:
            return None
        if self.is64:
            fmt = self._endian + "IIQQQQIIQQ"
            natural = 64
        else:
            fmt = self._endian + "IIIIIIIIII"
            natural = 40
        need = struct.calcsize(fmt)
        entsize = self.e_shentsize or natural
        if entsize < natural:
            return None
        off = self.e_shoff + index * entsize
        if off < 0 or off + need > len(d):
            return None
        return struct.unpack_from(fmt, d, off)

    def _parse_sections(self) -> None:
        if not self.e_shoff or not self.e_shnum:
            return
        raw: list[tuple[int, ...]] = []
        for i in range(self.e_shnum):
            sh = self._read_shdr(i)
            if sh is None:
                break
            raw.append(sh)
        names_blob = b""
        if 0 <= self.e_shstrndx < len(raw):
            sh = raw[self.e_shstrndx]
            names_blob = self.safe_slice(sh[4], sh[5])
        for i, sh in enumerate(raw):
            name = _cstr(names_blob, sh[0])
            self.sections.append(
                Section(
                    index=i,
                    name=name,
                    type=sh[1],
                    flags=sh[2],
                    addr=sh[3],
                    offset=sh[4],
                    size=sh[5],
                    link=sh[6],
                    info=sh[7],
                    addralign=sh[8],
                    entsize=sh[9],
                )
            )

    def safe_slice(self, offset: int, size: int) -> bytes:
        """Porzione di file entro i limiti (mai oltre la fine)."""
        if offset < 0 or offset >= len(self.data) or size <= 0:
            return b""
        return self.data[offset : offset + size]

    def section(self, name: str) -> Section | None:
        for sec in self.sections:
            if sec.name == name:
                return sec
        return None

    def section_data(self, sec: Section) -> bytes:
        if sec.type == SHT_NOBITS:
            return b""
        return self.safe_slice(sec.offset, sec.size)

    def section_entropy(self, sec: Section) -> float | None:
        if sec.type == SHT_NOBITS or sec.size == 0:
            return None
        return entropy(self.section_data(sec))

    # -- tabella dinamica --------------------------------------------------------

    def _parse_dynamic(self) -> None:
        blob: bytes | None = None
        for seg in self.segments:
            if seg.type == PT_DYNAMIC:
                blob = self.safe_slice(seg.offset, seg.filesz)
                break
        if blob is None:
            sec = self.section(".dynamic")
            if sec is not None:
                blob = self.section_data(sec)
        if not blob:
            return
        if self.is64:
            fmt = self._endian + "qQ"
            entsize = 16
        else:
            fmt = self._endian + "iI"
            entsize = 8
        for off in range(0, len(blob) - entsize + 1, entsize):
            tag, val = struct.unpack_from(fmt, blob, off)
            self.dynamic.append((tag, val))
            if tag == DT_NULL:
                break

    def _dynamic_strtab(self) -> bytes:
        strtab = next((v for t, v in self.dynamic if t == DT_STRTAB), None)
        strsz = next((v for t, v in self.dynamic if t == DT_STRSZ), 0)
        if strtab is not None:
            off = self.vaddr_to_offset(strtab)
            if off is not None:
                return self.safe_slice(off, strsz) if strsz else self.data[off:]
        sec = self.section(".dynstr")
        return self.section_data(sec) if sec is not None else b""

    def dynamic_strings(self, tag: int) -> list[str]:
        blob = self._dynamic_strtab()
        return [_cstr(blob, val) for t, val in self.dynamic if t == tag]

    @property
    def needed(self) -> list[str]:
        return self.dynamic_strings(DT_NEEDED)

    @property
    def soname(self) -> str | None:
        names = self.dynamic_strings(DT_SONAME)
        return names[0] if names else None

    @property
    def rpath(self) -> tuple[str, ...]:
        return tuple(self.dynamic_strings(DT_RPATH))

    @property
    def runpath(self) -> tuple[str, ...]:
        return tuple(self.dynamic_strings(DT_RUNPATH))

    @property
    def interp(self) -> str | None:
        for seg in self.segments:
            if seg.type == PT_INTERP:
                raw = self.safe_slice(seg.offset, seg.filesz).split(b"\0", 1)[0]
                return raw.decode("utf-8", "replace")
        return None

    # -- simboli -------------------------------------------------------------------

    def _read_symbol_table(self, sec: Section) -> list[Symbol]:
        if self.is64:
            fmt = self._endian + "IBBHQQ"
            natural = 24
        else:
            fmt = self._endian + "IIIBBH"
            natural = 16
        need = struct.calcsize(fmt)
        entsize = sec.entsize or natural
        if entsize < natural:
            return []
        strtab = b""
        if 0 <= sec.link < len(self.sections):
            strtab = self.section_data(self.sections[sec.link])
        blob = self.section_data(sec)
        out: list[Symbol] = []
        for off in range(0, len(blob) - need + 1, entsize):
            vals = struct.unpack_from(fmt, blob, off)
            if self.is64:
                st_name, st_info, st_other, st_shndx, st_value, st_size = vals
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = vals
            if off == 0 and st_name == 0 and st_value == 0:
                continue  # simbolo nullo
            out.append(Symbol(_cstr(strtab, st_name), st_value, st_size, st_info, st_other, st_shndx))
        return out

    def _parse_symbols(self) -> None:
        for sec in self.sections:
            if sec.type == SHT_SYMTAB:
                self.symbols = self._read_symbol_table(sec)
            elif sec.type == SHT_DYNSYM:
                self.dynsym = self._read_symbol_table(sec)

    @property
    def imports(self) -> list[Symbol]:
        """Simboli dinamici non risolti (import dalle librerie)."""
        return [s for s in self.dynsym if s.shndx == SHN_UNDEF and s.name]

    @property
    def exports(self) -> list[Symbol]:
        """Simboli dinamici definiti e visibili all'esterno."""
        return [
            s for s in self.dynsym if s.defined and s.name and s.bind != STB_LOCAL
        ]

    # -- sicurezza -----------------------------------------------------------------

    def security(self) -> Security:
        # RELRO
        has_relro = any(s.type == PT_GNU_RELRO for s in self.segments)
        bind_now = (
            any(t == DT_BIND_NOW for t, _ in self.dynamic)
            or any(t == DT_FLAGS and (v & DF_BIND_NOW) for t, v in self.dynamic)
            or any(t == DT_FLAGS_1 and (v & DF_1_NOW) for t, v in self.dynamic)
        )
        if has_relro and bind_now:
            relro = "Full"
        elif has_relro:
            relro = "Partial"
        else:
            relro = "No"

        # NX (stack non eseguibile)
        stack = next((s for s in self.segments if s.type == PT_GNU_STACK), None)
        nx: bool | None = None if stack is None else not bool(stack.flags & PF_X)

        # PIE
        has_interp = any(s.type == PT_INTERP for s in self.segments)
        has_dynamic = any(s.type == PT_DYNAMIC for s in self.segments) or bool(self.dynamic)
        if self.e_type == ET_DYN:
            pie = True
            pie_type = "PIE" if has_interp else "DSO"
        elif self.e_type == ET_EXEC:
            pie = False
            pie_type = "EXEC"
        else:
            pie = False
            pie_type = self.type_name

        # canary e fortify
        names = {s.name for s in self.dynsym} | {s.name for s in self.symbols}
        canary = "__stack_chk_fail" in names or "__stack_chk_guard" in names
        fortify = any(_FORTIFY_RE.match(s.name) for s in self.dynsym)

        return Security(
            relro=relro,
            canary=canary,
            nx=nx,
            pie=pie,
            pie_type=pie_type,
            fortify=fortify,
            rpath=self.rpath,
            runpath=self.runpath,
            stripped=not self.symbols,
            static=not has_interp and not has_dynamic,
        )

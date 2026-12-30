# revkit

Toolkit da terminale per il **reverse engineering di binari ELF** su Linux, pensato per CTF e studio.

Unisce un **parser ELF integrato** (zero dipendenze Python) per analisi statica immediata e un
**orchestratore** che delega ai migliori strumenti di sistema ciò che richiede più potenza:
disassemblaggio (`objdump`), estrazione stringhe (`strings`), tracciamento dinamico (`strace`/`ltrace`),
decompilazione (`radare2`/`rizin`) e ricerca gadget ROP (`ROPgadget`/`ropper`).

```
$ revkit info ./programma
revkit · info · ./programma

  File        ./programma
  Dimensione  12.5 KiB (12832 byte)
  MD5         426b9c87266a17047426ae258d53630b
  ...
ELF
  Classe        64-bit
  Tipo          EXEC (eseguibile non-PIE)
  Architettura  x86-64
  Entry point   0x401120
  Interprete    /lib64/ld-linux-x86-64.so.2
  Stripped      No

Sicurezza
  RELRO    No
  Canary   No
  NX       Sì
  PIE      No
  Fortify  Sì
```

## Dashboard interattiva

Lanciando `revkit` **senza argomenti** in un terminale si apre una dashboard a schermo intero
(TUI in Python puro, nessuna dipendenza): banner grande, tutti i comandi in una griglia a due
colonne, descrizione del comando selezionato, prompt per il file/argomenti e visualizzatore
dell'output con scroll.

```
$ revkit

  ██████╗ ███████╗██╗   ██╗██╗  ██╗██╗████████╗
  ██╔══██╗██╔════╝██║   ██║██║ ██╔╝██║╚══██╔══╝
  ██████╔╝█████╗  ██║   ██║█████╔╝ ██║   ██║
  ██╔══██╗██╔══╝  ╚██╗ ██╔╝██╔═██╗ ██║   ██║
  ██║  ██║███████╗ ╚████╔╝ ██║  ██╗██║   ██║
  ╚═╝  ╚═╝╚══════╝  ╚═══╝  ╚═╝  ╚═╝╚═╝   ╚═╝
  reverse engineering toolkit · ELF · CTF · v0.1.0

  COMANDI
  ▸ info       hash, ELF, sicurezza         disasm     disassemblaggio (objdump)
    security   mitigazioni (checksec)       decompile  decompilazione (r2/rizin)
    sections   sezioni ed entropia          gadgets    gadget ROP
    ...                                     ...
```

Tasti:

| Tasto | Azione |
|---|---|
| `↑` `↓` `←` `→` (o `h` `j` `k` `l`) | muovi nella griglia; con una colonna solo `↑`/`↓` |
| `1`-`9` | salto rapido alla voce N |
| `Home` / `End` (o `g` / `G`) | prima / ultima voce |
| `Invio` | seleziona il comando e apre il prompt degli argomenti |
| `Esc` | annulla il prompt / torna al menu; nel menu esce |
| `q` | esce dalla dashboard (o torna al menu dal visualizzatore) |
| `Ctrl+U`, `Backspace` | svuota / cancella nel prompt |
| nel visualizzatore: `↑` `↓` `PgSu` `PgGiù` `Home` `End` | scorri l'output |

- Nel prompt puoi scrivere il file e le opzioni come sulla riga di comando, ad esempio
  `./chall --filter main` o `./chall --json`; l'ultimo file usato viene ricordato.
- `trace` sospende la TUI ed esegue il tracciamento dal vivo (strace ha bisogno del terminale);
  premi Invio per tornare al menu.
- Se `revkit` viene eseguito senza terminale (es. `revkit | cat` o da script) stampa l'help
  classico, quindi resta compatibile con pipe e automazioni.

## Caratteristiche

- **Dashboard interattiva**: `revkit` senza argomenti apre la TUI a schermo intero con banner,
  menu di tutti i comandi, prompt e visualizzatore con scroll.
- **Analisi statica senza dipendenze**: header ELF, sezioni con entropia, segmenti, simboli,
  import, mitigazioni di sicurezza (stile `checksec`), hexdump, patch dei byte.
- **Orchestrazione di strumenti esterni**: `objdump`, `strings`, `strace`, `ltrace`,
  `radare2`/`rizin`, `ROPgadget`/`ropper`, con messaggi chiari e istruzioni di installazione
  quando mancano.
- **Output pulito e colorato** (disattivabile con `--no-color` o `NO_COLOR=1`), tabelle allineate,
  evidenziazione dei risultati di `--grep`.
- **JSON ovunque serva** (`--json`) per scriptare o integrare i risultati.
- **Sicuro per default**: l'analisi statica non esegue mai il binario e non usa `ldd`;
  `patch` lavora su una copia e non tocca l'originale senza `--in-place`.
- **Facile da estendere**: ogni comando è un piccolo modulo in `revkit/commands/`.

## Installazione

Requisiti: Python 3.9+ e Linux. Nessuna dipendenza Python obbligatoria.

```bash
cd ~/revkit

# opzione A: pipx (consigliata, comando globale isolato)
pipx install .

# opzione B: virtualenv
python3 -m venv .venv
source .venv/bin/activate
pip install -e .

# opzione C: senza pipx/venv (Ubuntu con pip "externally managed")
pip3 install --user --break-system-packages --no-build-isolation --no-deps -e .
# il comando viene installato in ~/.local/bin (deve essere nel PATH)

# opzione D: senza installare nulla
python3 -m revkit --help
alias revkit='python3 -m revkit'   # se ti va comodo
```

Verifica degli strumenti esterni:

```bash
revkit doctor
```

I comandi `info`, `security`, `sections`, `segments`, `symbols`, `imports`, `hexdump`, `patch`,
`report` e `strings` (con fallback integrato) funzionano **anche senza strumenti esterni**.

### Strumenti esterni opzionali

| Strumento | Serve per | Installazione |
|---|---|---|
| `file` | descrizione del tipo di file in `info` | `sudo apt install file` |
| `objdump` | `disasm` | `sudo apt install binutils` |
| `strings` | `strings` (in alternativa c'è il fallback Python) | `sudo apt install binutils` |
| `strace` | `trace` | `sudo apt install strace` |
| `ltrace` | `trace --ltrace` | `sudo apt install ltrace` |
| `r2` / `radare2` / `rizin` | `decompile` | `sudo apt install radare2` oppure `sudo apt install rizin` |
| `ROPgadget` | `gadgets` | `pipx install ROPgadget` |
| `ropper` | `gadgets` (alternativa) | `pipx install ropper` |

Per la modalità `--mode pdg` di `decompile` serve il plugin `r2ghidra` (`r2pm -ci r2ghidra`).

## Comandi

| Comando | Cosa fa | Esempio |
|---|---|---|
| `info` | Panoramica: hash, header ELF, sicurezza, librerie `NEEDED` | `revkit info ./chall` |
| `security` | Mitigazioni: RELRO, canary, NX, PIE, Fortify, RPATH, simboli | `revkit security ./chall` |
| `sections` | Sezioni con flag e entropia (utile per spotting packing) | `revkit sections ./chall --sort entropy` |
| `segments` | Segmenti con permessi e dimensioni (evidenzia W+X) | `revkit segments ./chall` |
| `symbols` | Simboli (`.symtab`, fallback `.dynsym`) con filtro e ordinamento | `revkit symbols ./chall --filter main` |
| `imports` | Funzioni importate e librerie richieste | `revkit imports ./chall` |
| `strings` | Stringhe con offset, filtro `--grep` evidenziato | `revkit strings ./chall --grep flag` |
| `hexdump` | Hexdump con offset e lunghezza arbitrari | `revkit hexdump ./chall --offset 0x1000 --length 128` |
| `disasm` | Disassemblaggio Intel/AT&T per funzione o intervallo | `revkit disasm ./chall --func main` |
| `decompile` | Decompilazione di una funzione con r2/rizin | `revkit decompile ./chall main` |
| `gadgets` | Gadget ROP con ROPgadget/ropper | `revkit gadgets ./chall --only "pop\|ret"` |
| `trace` | Traccia syscall o chiamate a libreria di un comando | `revkit trace -e trace=openat,read -- ./chall` |
| `patch` | Sovrascrive byte a un offset creando una copia | `revkit patch ./chall --offset 0x1180 --bytes "90 90"` |
| `report` | Report completo Markdown o JSON | `revkit report ./chall -o report.md` |
| `doctor` | Stato degli strumenti esterni | `revkit doctor` |

Usa `revkit <comando> --help` per tutte le opzioni.

### Dettagli utili

- **`--json`** è disponibile su `info`, `security`, `sections`, `segments`, `symbols`, `imports`,
  `strings` e `report`: l'output è facilmente pipelineabile con `jq`.
  ```bash
  revkit security ./chall --json | jq .security
  ```
- **Colori**: disattivati automaticamente se l'output non è un terminale o con `NO_COLOR=1`.
  Puoi anche usare `revkit --no-color <comando> ...` oppure `revkit <comando> ... --no-color`.
- **`symbols`**: se il binario è stripped (nessuna `.symtab`) usa automaticamente `.dynsym`;
  `--dynamic` forza `.dynsym`, `--limit N` e `--sort {address,name,size}` aiutano su binari grandi.
- **`disasm`**: su x86/x86-64 la sintassi predefinita è Intel (`--att` per AT&T).
  Con `--func` l'output viene ripulito dalle sezioni vuote di objdump.
- **`trace`**: il comando da tracciare va dopo le opzioni di revkit; `strace` scrive il tracciato
  su stderr, l'output del programma resta su stdout. Con `-o FILE` scrivi il trace su file.
- **`patch`**: accetta `"90 90"`, `"9090"`, `"0x90,0x90"`, `"\x90\x90"`. Senza `-o` crea
  `FILE.patched`; con `--in-place` modifica l'originale. Prima di scrivere mostra i byte vecchi e nuovi.
- **`report`**: `--with-strings` e `--with-symbols` arricchiscono il report; `--json` produce un
  documento strutturato con tutte le sezioni.

## Flusso tipico in CTF

```bash
# 1. Che roba è? Che protezioni ha?
revkit info ./chall

# 2. Cerco indizi nelle stringhe (flag, messaggi, librerie)
revkit strings ./chall --grep flag --min-len 5

# 3. Guardo i simboli e le chiamate importate
revkit symbols ./chall --filter main
revkit imports ./chall

# 4. Disassemblo / decompilo la funzione interessante
revkit disasm ./chall --func main
revkit decompile ./chall main

# 5. Se è stripped e non capisco dove iniziare, guardo entropia e sezioni
revkit sections ./chall --sort entropy

# 6. Traccio l'esecuzione per capire cosa fa davvero
revkit trace -e trace=openat,read,write -- ./chall input

# 7. Patcho un salto o un confronto e salvo una copia
revkit patch ./chall --offset 0x1180 --bytes "90 90 90 90 90" -o ./chall.patched

# 8. Archivio tutto in un report
revkit report ./chall --with-strings -o report.md
```

## Struttura del progetto

```
revkit/
├── pyproject.toml
├── README.md
├── revkit/
│   ├── cli.py            # parser argparse, dispatch, gestione errori
│   ├── tui.py            # dashboard interattiva (termios, ANSI, nessuna dipendenza)
│   ├── elf.py            # parser ELF 32/64, little/big endian, checksec
│   ├── runner.py         # esecuzione tool esterni + hint di installazione
│   ├── ui.py             # colori ANSI, tabelle, kv, dimensioni leggibili
│   ├── hexfmt.py         # formattazione hexdump
│   ├── errors.py         # RevkitError con hint
│   └── commands/         # un modulo per comando (info, security, ...)
└── tests/
    └── test_revkit.py    # 60 test (unittest, nessuna dipendenza, incl. TUI in pty)
```

Per aggiungere un comando basta creare un modulo in `revkit/commands/` che esponga
`NAME`, `HELP`, `DESCRIPTION`, `add_arguments(parser)` e `run(args) -> int`, e registrarlo
in `revkit/commands/__init__.py`.

## Test

```bash
python3 -m unittest discover -s tests -v
```

I test compilano piccoli binari C con `gcc` (se disponibile) per verificare parser, sicurezza,
simboli, import, CLI, patch, report e i comandi che usano strumenti esterni (saltati se assenti).

## Note e limiti

- Il tool è pensato per **eseguibili e librerie native in formato ELF** (C/C++/Rust/Go, ecc.).
  Non analizza bytecode Python/Java/.NET, firmware o eseguibili Windows PE.
- L'analisi statica **non esegue** il binario analizzato e non usa `ldd` (che può caricare librerie).
  Solo `trace` esegue il comando, su tua richiesta, sotto `strace`/`ltrace`.
- Il controllo delle mitigazioni è euristico e statico (come `checksec`): può dare falsi
  positivi/negativi in casi particolari (es. canary rilevato dalla presenza dei simboli).
- `decompile`, `gadgets` e `trace` richiedono gli strumenti esterni indicati da `revkit doctor`.
- `strace` può fallire in container o ambienti dove `ptrace` è bloccato (errore mostrato da strace).
- Testato su Linux x86-64 con Python 3.12.

## Avvertenza

Usa revkit solo su binari e sistemi che sei autorizzato ad analizzare (challenge CTF, tuoi
programmi, ambienti di laboratorio). Il reverse engineering di software di terzi può violare
licenze o leggi locali.

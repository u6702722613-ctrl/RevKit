# Guida rapida a revkit

Questa guida ti porta dalla prima apertura fino a un mini-esercizio completo di reverse
engineering su un binario di prova incluso nel progetto (`esempi/crackme`).

## 1. Aprire la dashboard

Da terminale digita:

```bash
revkit
```

Si apre la dashboard a schermo intero con:

- il **banner grande** di revkit in alto;
- la griglia dei **15 comandi**: colonna sinistra = analisi statica, colonna destra =
  disassemblaggio, decompilazione, gadget, trace, patch e report;
- in basso la descrizione del comando selezionato e i tasti disponibili.

Come muoverti:

| Tasto | Cosa fa |
|---|---|
| `↑` `↓` `←` `→` | spostano la selezione (nella griglia a due colonne) |
| `1`–`9` | saltano subito alla voce numero N |
| `Home` / `End` | prima / ultima voce |
| `Invio` | sceglie il comando e apre il campo dove scrivere file e opzioni |
| `Esc` | annulla il campo e torna al menu; dal menu esce |
| `q` | esce dalla dashboard |
| `Backspace` / `Ctrl+U` | cancellano un carattere / svuotano il campo |

Nel campo di input scrivi come sulla riga di comando, per esempio:

```
~/revkit/esempi/crackme
~/revkit/esempi/crackme --filter main
~/revkit/esempi/crackme --grep flag
```

L'output si apre nel **visualizzatore**: scorri con `↑`/`↓`, `PgSu`/`PgGiù`, `Home`/`End`;
premi `q` (o `Invio`/`Esc`) per tornare al menu.

> Le stesse cose funzionano anche come comando normale:
> `revkit info ~/revkit/esempi/crackme`.

## 2. Esercizio guidato: `esempi/crackme`

È un programmino che chiede una password e, se giusta, stampa una flag.
Percorso completo (copia e incolla un comando alla volta):

```bash
cd ~/revkit

# 1) Che file è? Che protezioni ha?
revkit info esempi/crackme

# 2) Cerco indizi nelle stringhe
revkit strings esempi/crackme --grep revkit

# 3) Che funzioni contiene?
revkit symbols esempi/crackme

# 4) Disassemblo e decompilo la funzione del controllo
revkit disasm esempi/crackme --func check_password
revkit decompile esempi/crackme check_password

# 5) Verifico le protezioni in dettaglio
revkit security esempi/crackme
```

Cosa hai scoperto:

- `strings` mostra in chiaro `revkit-2026` e la stringa
  `Accesso consentito! Flag: flag{reverse_engineering_con_revkit}`.
- `symbols` mostra la funzione `check_password` all'indirizzo `0x4011d6`.
- `decompile check_password` mostra la logica: confronta la lunghezza con `revkit-2026`
  e poi i caratteri uno a uno; se tutto combacia ritorna 1, altrimenti 0.

Prova il binario originale:

```bash
./esempi/crackme        # inserisci revkit-2026
./esempi/crackme        # inserisci qualsiasi altra cosa
```

### Bypass con `patch` (senza modificare l'originale)

L'offset nel file di `check_password` è `0x11d6` (in questo binario non-PIE `.text`
ha indirizzo virtuale = offset nel file). Sostituiamo i primi byte della funzione con
`mov eax, 1; ret` (`b8 01 00 00 00 c3`), così ritorna sempre "password giusta":

```bash
revkit patch esempi/crackme --offset 0x11d6 --bytes "b8 01 00 00 00 c3" -o /tmp/crackme_patched
printf 'qualsiasi-cosa\n' | /tmp/crackme_patched
```

Risultato: il programma stampa la flag anche con una password sbagliata.
`esempi/crackme` originale resta intatto; senza `-o` revkit crea `esempi/crackme.patched`.

### Traccia e report

```bash
# 6) Cosa fa il programma a livello di sistema (syscall)?
printf 'revkit-2026\n' | revkit trace -e trace=read,write -- ./esempi/crackme

# 7) Salvo un report completo
revkit report esempi/crackme --with-strings --with-symbols -o report.md
```

## 3. Che significano le protezioni (`security`)

| Protezione | Cosa vuol dire in pratica |
|---|---|
| **RELRO** | `Full`/`Partial` = GOT non (del tutto) scrivibile; `No` = si può sovrascrivere una voce GOT (es. `printf`) |
| **Stack canary** | c'è un valore di controllo sullo stack: un classico buffer overflow viene rilevato prima del `ret` |
| **NX** | lo stack non è eseguibile: non si può iniettare codice sullo stack e saltarci sopra |
| **PIE** | indirizzi fissi (`No`) = più facile; `Sì` = il binario viene caricato a indirizzi casuali (ASLR) |
| **Fortify** | uso di funzioni sicure tipo `__printf_chk`, `__strcpy_chk` |
| **Simboli** | `presenti` = nomi di funzioni leggibili; `stripped` = nomi rimossi, bisogna orientarsi con indirizzi e stringhe |

`No` colorato in rosso = protezione assente (più semplice da attaccare); `Sì`/`Full` in verde
= presente.

## 4. Comandi più utili (cheat sheet)

```bash
revkit info FILE                      # panoramica + protezioni
revkit security FILE                  # solo tabella protezioni
revkit sections FILE --sort entropy   # sezioni per entropia (utile per packer/cifratura)
revkit segments FILE                  # segmenti e permessi (cerca W+X)
revkit symbols FILE --filter main     # simboli, filtrabili
revkit imports FILE                   # funzioni importate dalle librerie
revkit strings FILE --grep flag       # stringhe con offset (evidenzia il match)
revkit hexdump FILE -o 0x1000 -l 64   # hexdump parziale
revkit disasm FILE --func main        # disassemblaggio di una funzione
revkit decompile FILE main            # pseudocodice C della funzione
revkit gadgets FILE --only "pop|ret"  # gadget ROP
revkit trace -e trace=openat,read -- ./programma
revkit patch FILE -o 0x1180 --bytes "90 90"
revkit report FILE --with-strings -o report.md
revkit doctor                         # stato degli strumenti esterni
```

Aggiungi `--help` a qualunque comando (es. `revkit disasm --help`) per vedere tutte le opzioni.
Molti comandi accettano `--json` per output leggibile da script (es. con `jq`).

## 5. Consigli per un binario sconosciuto

1. `revkit info` e `revkit security`: capisci tipo di file e protezioni.
2. `revkit strings --grep ...`: cerca `flag`, `password`, `correct`, messaggi di errore.
3. `revkit symbols` / `revkit imports`: capisci quali funzioni esistono e cosa usa
   (`strcmp`, `fgets`, `malloc`, ...).
4. `revkit disasm --func NOME` o `revkit decompile NOME`: leggi la logica della funzione
   interessante (spesso `main` o quella chiamata da `main`).
5. `revkit trace` se il binario fa cose strane a runtime (file aperti, rete, `execve`).
6. `revkit patch` per provare ipotesi (salto condizionale invertito/NOP, ritorno forzato, ...).
7. `revkit report` per archiviare tutto.

Se il binario è **stripped** (senza nomi), parti dai riferimenti alle stringhe:
`revkit strings` ti dà l'offset; `revkit sections` ti dice in che sezione si trova e
`revkit hexdump` ti mostra i byte intorno; da lì risali alla funzione con `disasm`.

## 6. Errori comuni

- **`file non trovato`**: controlla il percorso (relativo alla cartella corrente).
- **`non è un file ELF`**: revkit analizza solo binari/librerie ELF Linux (niente Python,
  Java, .NET, PE di Windows).
- **`strumento ... non trovato`**: serve un tool esterno; `revkit doctor` mostra cosa manca
  e come installarlo. I comandi di analisi statica funzionano comunque.
- **`funzione 'x' non trovata`**: in `decompile`/`disasm --func` usa il nome esatto visto con
  `revkit symbols` oppure l'indirizzo (es. `0x4011d6`); per `decompile` puoi anche provare
  `sym.nome` o nomi interni di r2 come `entry0`.
- **`trace` fallisce con `ptrace`**: succede in alcuni container o con restrizioni di sistema.
- **output lungo interrotto da `| head`**: è normale (broken pipe gestito).

## 7. Nota etica

Usa revkit solo su binari che sei autorizzato ad analizzare: challenge CTF, tuoi programmi,
ambienti di laboratorio. Il reverse engineering di software di terzi può violare licenze o
leggi locali.

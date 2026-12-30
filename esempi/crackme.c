/* Piccolo crackme di esempio per esercitarsi con revkit.
 *
 * Compilazione (già fatta, vedi esempi/README):
 *   gcc -O0 -fno-stack-protector -no-pie -Wl,-z,norelro \
 *       -o crackme crackme.c
 *
 * La password corretta è "revkit-2026": se la inserisci il programma
 * stampa la flag; altrimenti dice "Password sbagliata".
 */
#include <stdio.h>
#include <string.h>

static int check_password(const char *input) {
    const char *secret = "revkit-2026";
    if (strlen(input) != strlen(secret)) {
        return 0;
    }
    for (int i = 0; secret[i] != '\0'; i++) {
        if (input[i] != secret[i]) {
            return 0;
        }
    }
    return 1;
}

int main(void) {
    char buf[64];
    printf("Inserisci la password: ");
    fflush(stdout);
    if (!fgets(buf, sizeof(buf), stdin)) {
        return 1;
    }
    buf[strcspn(buf, "\n")] = '\0';

    if (check_password(buf)) {
        printf("Accesso consentito! Flag: flag{reverse_engineering_con_revkit}\n");
        return 0;
    }
    printf("Password sbagliata. Riprova.\n");
    return 1;
}

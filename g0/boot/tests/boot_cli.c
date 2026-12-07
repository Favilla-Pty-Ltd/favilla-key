/* boot_cli SLOT PUB MINVER: runs boot_check on a slot file as the bootloader
 * would at 0x08008000 with the app's 252 KB of non-secure SRAM, prints the result code. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "boot_image.h"
int main(int c, char **v) {
    if (c != 4) return 99;
    static uint8_t slot[BI_SLOT_SIZE]; memset(slot, 0xFF, sizeof slot);
    FILE *f = fopen(v[1], "rb"); if (!f) return 98; (void)!fread(slot, 1, sizeof slot, f); fclose(f);
    uint8_t pub[60]; f = fopen(v[2], "rb"); if (!f || fread(pub, 1, 60, f) != 60) return 97; fclose(f);
    uint8_t m[32]; uint32_t ver, fl;
    int r = boot_check(slot, BI_SLOT_ADDR, pub, (uint32_t)strtoul(v[3], 0, 0), 0x20000000u, 0x2003F000u, m, &ver, &fl);
    printf("%d ", r); for (int i = 0; i < 32; i++) printf("%02x", m[i]); printf(" %u %u\n", ver, fl);
    return 0;
}

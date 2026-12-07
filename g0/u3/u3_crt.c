/* The startup file calls __libc_init_array, which calls _init. With
 * -nostartfiles (no crt0: nothing exits, no stdio is linked) the C library's
 * crti/crtn are not linked, so the two empty hooks live here. */
void _init(void) {}
void _fini(void) {}

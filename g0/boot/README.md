# g0/boot: the U375 signer's locked bootloader

See `g0/u3/README.md` (The locked bootloader), `boot_image.h` for the image
format, `boot_main.c` for the TrustZone layout and `PROVISIONING.md` for the
option bytes. Tests:

```
sh g0/boot/tests/run_lms.sh
```

```
sh g0/boot/tests/run_floor.sh
```

```
sh g0/boot/tests/run_install.sh
```

```
python3 -P g0/boot/tests/test_enter.py
```

```
pip install hsslms==0.1.3
```

```
sh g0/boot/tests/run_boot.sh
```

`tests/lms_vectors.h` is made by `tests/make_vectors.py` (RFC 8554 Appendix F
from cisco/hash-sigs, plus signatures from cisco/hash-sigs and hsslms with
throwaway test keys). No private key is ever kept in this repo.

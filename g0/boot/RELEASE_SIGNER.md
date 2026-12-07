# Releasing a signer update (U375, KEYPQ1)

Owner's ruling 4 Dec 2026 (option A): each ESP32 release carries the matching
signed signer image. On the KEY, Settings > Signer offers it; the signer itself
waits for a fresh ENTER press; its bootloader checks the signature and the floor
and installs at the next start.

The signing key never leaves the Forge. Nothing below puts it on GitHub.

1. **GitHub, the firmware repo, Actions > firmware > Run workflow:** pick
   `main`, set the signer version (one higher than the last release) and, for
   a security fix only, the floor to that same version (once installed,
   nothing older boots again). Leave the floor at 0 otherwise.
2. **GitHub, that run's page:** download the `u3-signer` artifact. It holds
   `favilla_u375.slot` (the image without its signature) and
   `favilla_u375.digest` (the 32-byte hash to sign). The build is
   reproducible: the same commit and numbers give the same digest.
3. **The Forge:** sign the digest with the production HSS key (cisco/hash-sigs;
   each signature uses up one of the key's 1,024 one-time keys, and the tool
   records that before it writes the signature):
   ```
   demo sign favilla_signer favilla_u375.digest
   ```
4. **The Forge:** attach the signature to the slot:
   ```
   python3 g0/boot/tools/fv_image.py attach favilla_u375.slot favilla_u375.digest.sig favilla_u375_signed.bin
   ```
5. **The Forge:** put it into the ESP32 firmware (prints the version and fingerprint M):
   ```
   python tools/embed_signer.py favilla_u375_signed.bin
   ```
6. **The Forge:** build and sign the ESP32 release as usual. Put the M from
   step 5 in the release notes: the KEY shows the same fingerprint before the
   owner presses ENTER.
7. **The firmware repo:** commit `src/signer_image.cpp` only if this release
   should carry it from source; otherwise put the empty one back:
   ```
   python tools/embed_signer.py --none
   ```

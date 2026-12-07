# Favilla KEY Updater

A Windows program that puts a new KEY firmware on a KEY over USB, for owners who
want the newest drop without PlatformIO. Source: `favilla_updater.py` (Python,
esptool in-process, a Tk window). Built by `.github/workflows/updater.yml`.

## What it does
1. Finds the KEY on USB (Espressif vendor id 303A). The owner opens
   Settings > Device > Flash mode on the KEY first.
2. Gets the firmware: the newest release of the public releases repo
   (`Favilla-Pty-Ltd/favilla-key-releases`, overridable with the
   `FAVILLA_RELEASES_REPO` environment variable), or a file the owner picks.
3. Checks it: an ESP32-S3 app that fits app0 (0x640000); for a release, the
   sha256 and size in `manifest.json`, and the Secure Boot v2 signature against
   the Favilla public key built into the program.
4. Asks the KEY (esptool `get_security_info`) whether Secure Boot and flash
   encryption are on.
5. Writes the app only, at 0x10000 (`--no-stub` on a Secure Boot KEY). Never
   the bootloader, the partition table or NVS.

## What it refuses
- Flash encryption on: nothing written.
- Secure Boot on and the image not verified against the Favilla key.
- A release whose sha256, size or signature does not match.
- An image for another chip, or bigger than app0.

## Releasing a drop
1. Build `favilla_key_fido_release` on the Dev PC.
2. For Secure Boot KEYs: sign `firmware.bin` on the Forge (Secure Boot v2), giving
   `firmware-signed.bin`. For the dev units (no Secure Boot) the plain `firmware.bin` works.
3. `python tools/flasher/make_release.py <image .bin> 11hp "notes"` writes `manifest.json`.
4. Make a release in the public releases repo (tag `key-11hp`) with both files as assets.

## The public key (added later)
The dev units have no Secure Boot, so for now releases can be unsigned and the
program has no key built in: it checks a release by its manifest's sha256 and
only updates KEYs without Secure Boot.

When the production key is ready, put its **public** half at
`tools/flasher/favilla_sb_pub.pem` (on the Forge:
`espsecure extract_public_key --version 2 --keyfile <signing key> favilla_sb_pub.pem`)
and push. The workflow builds it in, and from then on a signed release must
verify and Secure Boot KEYs can be updated. Nothing else changes. It is not
secret; the private key never leaves the Forge.

## Tests
`python tools/flasher/test_updater.py` (throwaway key, fake S3 image: layout,
descriptor, signature good / wrong key / tampered, manifest, security parse).
`FavillaKeyUpdater.exe --selftest` checks the bundled esptool and espsecure.

## Not yet
- No code-signing certificate: Windows SmartScreen warns on first run.
- No anti-rollback: it will write an older signed release if asked (#58).

## The window

`updater_window.py` draws the window in the Favilla style: the Entropy Ember and
the FAVILLA KEY wordmark, brass on the dark ground, Archivo and JetBrains Mono.
The fonts and the icon live in `assets/` and are built into the exe; on Windows
the fonts are loaded for this program only, nothing is installed on the PC.
Fonts: SIL Open Font License (`assets/LICENSE-*.txt`).

To see each state without a KEY: `python favilla_updater.py --demo NAME`, where
NAME is `start`, `connected`, `ready`, `writing`, `done`, `failed` or `details`.

# Favilla KEY firmware

**Not independently audited yet.** Treat it as unaudited.

Firmware for the Favilla KEY: a hardware Nostr signer, Bitcoin wallet and
password and passkey vault. An ESP32-S3 runs the screen, radios and the KEY's
web page; a second chip, the signer, holds and uses the keys in isolation, behind
an NXP SE051 secure element. The signer is an STM32G0B1 on every KEY working
today and an STM32U375 on KEYs for sale; the code is the same.

- `src/`: the ESP32-S3 firmware and the KEY's web page (`pwa.html`)
- `g0/`: the isolated signer (STM32G0B1, and STM32U375 in `g0/u3/`)
- `extension/`: the browser extension for signing in with the KEY
- `docs/AUDIT_GUIDE.md`: start here to review the code
- `docs/KNOWN_ISSUES.md`: the gaps we know about
- `docs/`: protocols, including `BLE_PASSKEY_PROTOCOL.md`
- `tools/verify_release.py`: check a signed release against your own build

Builds of the main firmware and the G0 signer are reproducible: `REPRODUCE.md` says
how to rebuild a release and get the same file, and what is not covered yet; `PINNING.md` lists the pinned toolchain.

## The quantum vault split

`docs/PQSB_SPLIT.md` describes a way to spend from a PQSB vault (the lock is Espresso Systems',
github.com/EspressoSystems/PQSB) with a hardware signer: the signer keeps the secrets, the phone
or another computer does the search with only the top part of each. The split is ours, first
published here on 7 Dec 2026. It is a test and has not been reviewed. If you build on it, please
link to that document.

## About

The Favilla KEY is made by Favilla Pty Ltd, Western Australia.

- Website: https://favillakey.io
- General contact: info@favillakey.io
- Security reports: security@favillakey.io, or privately through this
  repository (see `SECURITY.md`)

## Licence

Copyright (C) 2026 Favilla Pty Ltd.

Licensed under the GNU General Public License v3.0 (`LICENSE`). Third-party
code keeps its own licence (`THIRD_PARTY_NOTICES.md`). Security reports:
`SECURITY.md`.

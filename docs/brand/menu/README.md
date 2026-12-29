# Menu icons

One icon per page, the same on the KEY and in both apps. The SVGs here are the source.

- The KEY: `python3 scripts/make_menu_icons.py` turns them into `src/menu_icons.h` (24 px for rows, 20 px for titles).
- The apps: `bitcoin`, `receive`, `key`, `keyshield`, `keyring` and `info` match symbols they already have. The rest are for them to add.

Most are from [Lucide](https://lucide.dev) 1.96.0 (ISC licence, `LUCIDE-LICENSE.txt`). The Bitcoin symbol is the brand's own (`docs/brand/mode-bitcoin.svg`). The key ring and the key in a shield are the iPhone app's (`scripts/make_btc_icons.py` there), the key and shield in them Lucide's.

27 Dec 2026: the VAULT menus and Phones too: `phone`, `passkey`, `password`, `code`, `backup`, `gear`, `bluetooth`, `browser`, `user`, `limit`, `lock`, `battery`, `flash`, `chip` (Lucide).

29 Dec 2026: the NOSTR page and Settings too: `apps`, `shield`, `signing`, `device`, `screen`, `sound`, `sleep`, `timer`, `label`, `advanced`, `wifi`, `radio`, `haptic`, `touch`, `colours`, `dice`, `relays`, `motion`, `game` (Lucide). `nostr` is the brand's own (`docs/brand/mode-nostr.svg`).

29 Dec 2026 (the owner): `vault` is the VAULT title, the brand's own shield, not a padlock. It is `docs/brand/mode-vault.svg` redrawn on a 20 px grid so its squares stay sharp in a title. The apps use their full-size vault symbol (`ModeVault`, `mode_vault`) wherever VAULT is meant. `lock` means locked (the readout lock, the lock shortcut).

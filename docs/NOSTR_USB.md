# Nostr for websites, over USB

KEY 11jl, extension 0.9.0 (30 December 2026). **Tested on a computer, not yet on a board.**

The browser extension gives a Nostr website `window.nostr` (NIP-07). Every request goes over the cable to a KEY in NOSTR
mode over USB, and the KEY decides. The website and the browser never hold the owner's private key.

## What the owner does

1. Pair the browser with the KEY once (Settings, Browsers). The same pairing serves VAULT and NOSTR mode.
2. On the KEY, in NOSTR mode: Settings, Network, Change mode, USB. It restarts with no Wi-Fi and no Bluetooth.
3. On the website: sign in with an extension. The KEY shows the website's name; ENTER lets it in.
4. The KEY's own signing setting then applies: Auto signs, Manual shows the event and waits for ENTER.

NOSTR, Websites on the KEY lists them. Each can be removed, and each has a Messages switch. It is **off** for a new
website: `nip04` and `nip44` calls are refused until the owner turns it on, on the KEY.

## How it is built

- Each website is one NIP-46 app of the KEY, with its own client key, kept in the extension's storage. A request is an
  ordinary kind 24133 event. It joins the queue the phone's requests use over Bluetooth, so the rules, the approval page
  and the signer are the same code. There is no second signing path.
- `src/usb_nostr.inc` is the KEY's end. The commands are in `src/chan_proto.h` (`C_NOSTR_INFO` and what follows). Every
  message carries the browser's mac and counter (`src/chan_key.h`), and an event or a reply goes in parts.
- `extension/favilla-login/nip07.js` runs in the page, `nip07cs.js` carries the calls, `nip07bg.js` does the work.
  `window.nostr` is put into secure top pages only, while the browser is paired and the setting is on.
- The website's name comes from the browser's record of the tab, never from the page. The KEY shows 23 characters; of a
  longer name it shows the end.
- The extension checks each signed event before the page gets it: the same kind, time, tags and text, the owner's public
  key, and a right signature.

## What it does not protect against

- The KEY is told the website's name by the extension. A browser that has been taken over can give a false name, or ask
  under the name of a website already allowed. In Manual mode the KEY still shows what is signed.
- A website allowed to read messages can read any it can fetch, for as long as it is allowed and the KEY is there.
- The KEY has 16 places for apps and websites together.

## Tests

- `NODE_PATH=$(npm root -g) node extension/tests/nostr_test.mjs`: the extension in a real Chromium against the KEY's own
  channel code (`harness/usb_nostr/key.cpp`). The cable and the signer are pretended.
- `sh harness/screens/run.sh`: the KEY's pages.

Chrome and Edge only: Firefox and Safari have no WebHID.

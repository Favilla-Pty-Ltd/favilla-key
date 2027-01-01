# Nostr for websites, over USB

KEY 11jm, extension 0.9.4 (1 January 2027). **On a board since 31 December: a website signed in to its relays over USB in the Bluetooth life.**

The browser extension gives a Nostr website `window.nostr` (NIP-07). Every request goes over the cable to a KEY in NOSTR
mode with Bluetooth, beside the phone, and the KEY decides. The website and the browser never hold the owner's private key.

## What the owner does

1. Pair the browser with the KEY once (Settings, Browsers). The same pairing serves VAULT and NOSTR mode.
2. Have the KEY in NOSTR mode with Bluetooth (Settings, Network, Change mode, Bluetooth). There is nothing to switch for
   the cable. Wi-Fi mode does not listen on it: there is not enough memory for both. An owner who keeps Bluetooth turned
   off gets a USB choice there instead, with no radio.
3. On the website: sign in with an extension. The KEY shows the website's name; ENTER lets it in.
4. The KEY's own signing setting then applies: Auto signs, Manual shows the event and waits for ENTER.

NOSTR, Apps on the KEY lists them with the phone's apps. Each can be removed, and each has a Messages switch. It is **off** for a new
website, and since 11kk for every new app: `nip04` and `nip44` calls are refused until the owner turns it on, on the KEY.

## How it is built

- Each website is one NIP-46 app of the KEY, with its own client key, kept in the extension's storage. A request is an
  ordinary kind 24133 event. It joins the queue the phone's requests use over Bluetooth, so the rules, the approval page
  and the signer are the same code. There is no second signing path.
- In the Bluetooth life the app channel's own task reads the cable too (`vchan::beginShared`), so it costs no second
  stack. A reply goes back the way its client came: the browser never gets the phone's, nor the phone the browser's
  (`btbUsbClient` in `src/key/bunker.inc`).
- A site signs in to its relays by itself, many at once (kind 22242), and the KEY takes about 1.3 s for each. The
  extension puts what a person did first, keeps the ten newest of a site's relay sign-ins waiting (one a relay), and
  refuses one that has waited 30 seconds. Messages to read wait behind what a person did too. When the KEY says
  messages are off for a site, its owner is told once and the KEY is not asked again for 15 seconds.
- Some sites keep a queue of their own and send the next request only when the last is answered (Coracle does), so the
  extension cannot see that a like is waiting. When relay sign-ins come one at a time a site gets six in a minute and the
  rest are refused at once. A relay that was refused treats the owner as not signed in: one that asks for a sign-in may
  not show its posts or take new ones until the site tries it again.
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
- `sh harness/usb_nostr/route.sh`: a phone and a browser at once, each its own replies.
- `sh harness/screens/run.sh`: the KEY's pages.

Chrome and Edge only: Firefox and Safari have no WebHID.

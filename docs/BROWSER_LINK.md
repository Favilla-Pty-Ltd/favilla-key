# Browser link: sign up, change a password or sign in on a computer the KEY is not plugged into

Firmware issue #136. Owner's rulings, 21 Dec 2026:

1. The answer comes back to the computer over Nostr relays, encrypted.
2. The extension may receive a password for this flow only. It fills the boxes and keeps nothing. ("It has to go to the browser anyway so it can enter the field.") The USB channel's rule is unchanged: there the KEY never sends a password to the extension.
3. The KEY shows the site before ENTER, the phone and the extension show the same code, and a QR works once and runs out after 2 minutes.

Status, 22 Dec 2026: built on both sides, not yet run end to end with a real phone, relay and KEY. Extension 0.6.0 (`link.js` the bytes, `phone.js` the pop-up, `content.js` `linkFill` the page); iPhone app build 467 and later, Android run 81 and later. The KEY needed no change: the apps use the commands they already have.

## What the owner does

1. Extension popup, on the computer: "Make a password", "Change the password" or "Sign in" (the page decides which is offered first). A QR appears.
2. Favilla app, on the phone: scan it. The app shows the site, the username and a six-digit code. The popup shows the same code.
3. KEY: it shows the site. ENTER.
4. The page's boxes are filled. The popup and the app both say so.

## Who trusts what

- **The browser has a key.** The extension makes one long-term key the first time it is used (the browser key, `b`). Every QR is signed with it.
- **The phone remembers browsers.** The first QR from a browser key the app has not seen is a pairing: the app says so plainly, shows the six digits and waits for the owner to say they match the popup. It then keeps that key with a name ("Chrome on Windows") and the date.
- **A known browser needs no extra tap.** The code is still shown on both screens.
- **An unknown browser key later on is a warning.** A web page can draw a QR, but it cannot sign one with a paired browser's key. So after pairing, a faked QR reaches the owner as "This is not a browser you have paired". The app must make that page hard to tap through, and must never send a saved password (op 3) to a browser that was paired less than a minute ago without that warning having been shown.
- **What the code does and does not do.** The six digits prove that the phone and the popup hold the same three keys, so nobody swapped the QR on the way. They do not prove the QR came from the popup and not from a page that copies the popup's look: only the pairing warning does that. The app's pairing page says to open the QR from the Favilla button in the browser's toolbar.
- **The KEY is the last word.** It shows the site it is about to make, change or send a login for, and does nothing without ENTER.
- **Relays see** two one-time public keys and the time. The site, the username and the password are never on a relay in the clear; the site and username are only in the QR.

Nothing here is a secret the KEY has to bring back from the recovery words. A lost browser key or a lost list of browsers means pairing again.

## The QR

Text, at most 1,200 characters, typically about 320:

```
favilla:link?v=1&o=<op>&b=<browser key>&e=<session key>&t=<time>&r=<relays>[&n=<name>]&s=<site>[&u=<user>]&g=<signature>
```

| Field | Meaning | Form |
|---|---|---|
| `v` | version | `1` |
| `o` | what is asked | `1` new login, `2` change this login's password, `3` fill a saved login, `4` page by page (below) |
| `b` | the browser's long-term public key | 32 bytes (x-only secp256k1), base64url, no padding |
| `e` | this session's public key, made fresh for each QR | the same form |
| `t` | when the QR was made | Unix seconds, 10 digits |
| `r` | relays to answer on | 1 to 4 host names (optionally `:port`), comma separated, lower case, no `wss://` |
| `n` | the browser's name for the pairing page | up to 40 printable ASCII characters, percent-encoded, optional |
| `s` | the site | 1 to 100 printable ASCII characters, percent-encoded. The tab's host name, never text from the page |
| `u` | the username | up to 100 printable ASCII characters, percent-encoded, optional |
| `g` | the browser key's signature | 64 bytes (BIP-340), base64url |

Each field at most once; any other field, or a field twice, is refused.

**The signature** is BIP-340 over SHA-256 of these nine lines joined by `\n`, as UTF-8, with the keys as lower-case hex and the relays as written in `r`:

```
favilla-link-1
<o>
<b hex>
<e hex>
<t>
<r>
<n, or empty>
<s>
<u, or empty>
```

**The phone refuses** a QR whose signature fails, whose time is more than 30 s ahead of the phone's clock or more than 120 s behind it, or whose fields break the forms above.

**The camera form** (22 Dec 2026). The same QR as a web link, so the phone's own camera can open the app:

```
https://favillakey.io/link/#v=1&o=...&g=<signature>
```

Everything after `#` is exactly what follows `favilla:link?` in the first form: the same fields, rules, signature and 1,200 character limit (counted on the whole text). A reader takes either prefix, exactly as written, and nothing else (no `www.`, no `http:`, no query). The part after `#` is never sent to a web server. favillakey.io/link/ is the page a phone without the app sees; it removes the fragment from the address bar. The apps must check a link that arrives this way as they check a scanned one, trust rules included: any web page on the phone can open such a link. The extension shows the first form until both apps read the second.

## The code

```
SHA-256( "FAVILLA-LINK-CODE-1" || b (32) || e (32) || p (32) )
```

The first four bytes as a big-endian number, modulo 1,000,000, shown as six digits. `p` is the phone's one-time public key for this session.

## Messages

Each message is one Nostr event of kind **28333** (in the range relays do not keep), signed by the sender's session key, with exactly one tag `["p", <recipient hex>]`. The content is the JSON body, NIP-44 version 2 encrypted between the two session keys. The browser listens for `{"kinds":[28333],"#p":[e],"since":t-60}` on the relays in the QR.

| From | Body | When |
|---|---|---|
| phone | `{"t":"hello","v":1,"n":"<phone's name, up to 40>"}` | straight after a good scan. Its signer is `p` |
| phone | `{"t":"result","ok":true,"p":"<password>"[,"u":"<username>"][,"c":"<current password>"]}` | after ENTER on the KEY |
| phone | `{"t":"result","ok":false,"why":"<reason>"}` | when it will not happen |
| browser | `{"t":"done","filled":<boxes filled>}` | after filling, so the phone can say so |

- `p` and `c` are 1 to 200 characters, `u` up to 100. `u` is sent when it differs from the QR's or the QR had none. `c` is only for op 2, for a form that asks for the current password.
- Reasons: `declined` (BACK on the KEY), `locked`, `busy`, `timeout`, `no-login` (op 2 or 3 and the KEY has no such login), `not-vault`, `error`. The extension shows an unknown reason as `error`.

**The browser's rules** (`session()` in `link.js`):

- The first good hello fixes the phone's key for the session. A second hello is ignored.
- A result counts only from that key, only after its hello, and only once.
- Messages dated more than 60 s before the QR, or arriving more than 5 minutes after it, are ignored.
- Anything that does not open, verify and parse is ignored without a word.
- The password is put into the page and dropped. It is never written to storage, the log or the clipboard, and the session key is forgotten when the popup closes.

## Page by page (op 4)

The owner's ask of 22 Dec 2026, after a bench on a site with the email on one page and the password on the next: do it as the cable does. Over USB the KEY types the username on the first page and is asked again on the password page, so the browser holds nothing. Op 4 is the same over the phone: **one scan, then one ENTER on the KEY for each page.** No password waits in the browser between pages; only this session's key does.

The QR, the hello, the code, the trust rules and the events are as above. After the hello the phone does nothing until the browser asks. For trust, op 4 counts as op 3: it can ask for a saved login.

| From | Body | When |
|---|---|---|
| browser | `{"t":"ask","i":<1, 2, ...>,"w":"<what>"[,"u":"<username>"]}` | the page in front of the owner has these boxes |
| phone | `{"t":"got","i":<the same>,"ok":true, ...}` | after ENTER on the KEY |
| phone | `{"t":"got","i":<the same>,"ok":false,"why":"<reason>"}` | when it will not happen. The session stays open |
| browser | `{"t":"done","i":<the same>,"filled":<boxes filled>}` | after filling |
| either | `{"t":"end"}` | finished, or stopped by the owner. Nothing after it counts |

| `w` | The page has | The phone asks the KEY | `got` carries |
|---|---|---|---|
| `user` | a username box only | `FILL` | `u` and nothing else. The phone drops the password the KEY sent with it: it must never go in this answer |
| `login` | a password box, with or without a username box | `FILL`, with `u` if given | `p`, and `u` when it differs from the ask's or the ask had none |
| `code` | a one-time code box | `OTP` | `o`, 6 to 8 digits |
| `new` | a new password box (sign-up). `u` is always given | as op 1 | `p` |
| `change` | current and new password boxes | as op 2 | `p`, `c`, and `u` as for `login` |

- The KEY needs no change. Asked again for the same site by the same phone within 60 s it shows "Send again?" (one ENTER), and an OTP request within 60 s of a FILL shows that login's code alone (`docs/BLE_PASSKEY_PROTOCOL.md`).
- One ask at a time, `i` counting up from 1, 8 at most. The phone answers each `i` once and ignores an `i` it has seen or one out of order. A `got` with a field its `w` does not carry is refused by the browser as `error`.
- The first `ask` usually arrives straight after the hello, while the phone may still be showing its pairing or warning page: the phone holds it until the owner has said yes, and never sends it to the KEY before.
- The browser gives up on an ask after 150 s and may then send the next one. An `ask` with a higher `i` replaces one still open: the phone drops the older and does not answer it.
- The site is the QR's for the whole session. The browser asks only while that tab is on that same host, and only for boxes that are on the page.
- The session ends 5 minutes after the QR was made, at `end`, or when either side goes away.
- The phone shows what is being asked each time ("the page asks for your username"), that it is waiting for the next page in between, and a Stop button all the time.
- The extension (0.7.0) runs the session in its service worker, so it lives on when the pop-up closes. It asks by itself once for each kind of page, and again only when the owner presses the Favilla button in the box. It remembers the username between pages, in memory, never the password. The camera form and op 4 are behind one switch in Options, "My phone has the new Favilla app", on by default since 0.7.2.
- After a password is filled (0.7.1) the extension looks at the tab every 1.5 s and sends `end` once three looks running find no password box, no code box and no words of a second step on show (a hidden heading does not count, 0.7.3), so the phone says it is finished within about 5 s of signing in. If it cannot tell, `end` goes 90 s after the password.
- Tests in a real Chromium: `NODE_PATH=$(npm root -g) node extension/tests/pages_test.mjs`.
- Vectors: `extension/link_pages_vectors.json`, ten steps in order. Tests: `node extension/tests/link_pages_test.mjs`.

## What the app asks of the KEY

Nothing new. In VAULT, with the app's own link to the KEY:

| Op | The app does | The KEY shows |
|---|---|---|
| 1 new | makes the password as it does for NEW LOGIN (`GEN_PW`), then `PW_SAVE` with the site and username from the QR | the site, ENTER to save |
| 2 change | as NEW PASSWORD on that login: `PW_SAVE` with the keep-old flag. Sends the new one as `p` and the old one as `c` | the site, ENTER |
| 3 fill | `FILL` for that site and username | the site, ENTER |

If the KEY is not in VAULT, is locked or is busy, the app sends the matching reason so the popup can say what to do.

## Relays

The extension's list defaults to `nos.lol`, `relay.damus.io` and `relay.primal.net`, the same as the vault link, and can be changed in Options. The phone posts to every relay in the QR; one that accepts is enough.

## Tests and vectors

- `node extension/tests/link_test.mjs`: 45 checks, both ends in one process: every changed field breaks the signature, expiry, a second hello, a result from a stranger, replays, bad passwords.
- `extension/link_vectors.json`: fixed keys, the QR, its digest, the code, and the three messages with the NIP-44 key, nonce, plaintext and content. Both apps must read the QR, reach the same code, open all three events and make the hello's content byte for byte. Never change the vectors to fit an app.
- The bundled library (`nostr.js`, see `LICENSES.txt`) was checked against the vault link's own vectors (`harness/pqsb_split/link_vectors.json`): the three BIP-340 signatures, the conversation key and the four NIP-44 payloads all match.

## The pop-up (extension 0.6.0 to 0.6.2)

- The site is the tab's own host name (without `www.`). https pages only, and `localhost` for the test pages.
- The Favilla button in a login box opens this same pop-up, already on the QR, when no KEY is paired and connected over USB (0.6.2, the owner's ask of 22 Dec 2026). It is always the toolbar's pop-up, never a QR drawn in the page, which a page could copy. Only a real click does it.
- It needs a password box on the page before it starts. A page that asks for the username first says to go on to the password page.
- A new login needs a username, so the KEY never saves one with nobody's name on it.
- The QR is drawn only once a relay has answered the subscription, and names only the relays that did: relays do not keep these events, so a hello sent before anyone listens is lost.
- Before it fills, the page function checks that the tab is still on the same host. If not, nothing is filled and the phone is told `filled: 0`.
- The password goes from the relay message to the page's boxes. It is never stored, logged, shown or copied. Closing the pop-up (a click on the page does it) ends the session. If the KEY had already saved a new password, "Sign in" fetches it, and on a sign-up page it fills both new boxes.
- A box that takes fewer characters than the password has is said plainly, so a cut password is not sent.
- Options has the relay list and "Reset phone pairing" (a new browser key). The keys in the extension's storage are closed to the scripts that run beside web pages.
- Limits: boxes inside frames or closed page components are not found, and two-page sign-ins fill the password page only.

`NODE_PATH=$(npm root -g) node extension/tests/popup_test.mjs` runs it in a real Chromium with a stand-in relay and phone: sign-up, change, sign-in, a stranger's message, a relay down, the tab moved to another site, refusals, short boxes, and nothing left in storage.

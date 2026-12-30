# Sign in with Favilla

**Draft, 30 December 2026. Not live yet:** the KEY's side is written (drop 11jh) and has not
run on a KEY; the phone apps and the web link are not built. Do not ship a button against it.

For developers of Nostr apps who want a "Sign in with Favilla" button. The owner's key stays
on the KEY. Your app gets signatures, never the key. It is plain NIP-46, the
`nostrconnect://` form, so a client that already has "Sign in with Clave" or "Nostr Connect"
needs only a different link.

## 1. Make the request

A fresh client key pair and a fresh random secret for each sign-in:

```
nostrconnect://<client pubkey, hex>?relay=wss%3A%2F%2Frelay.favillakey.io&relay=<yours>&secret=<random>&name=<your app>&callback=<yourapp%3A%2F%2Fsigner>
```

- `secret`: 1 to 64 printable ASCII characters, no spaces. 32 hex characters are plenty.
- `relay`: include `wss://relay.favillakey.io`, and any of your own. A KEY used on Wi-Fi holds
  one relay at a time, and that is the first of its own unless the owner changed it.
- `name`: what the owner reads on the KEY. The first 23 bytes; plain letters and numbers show best.
- `callback`: your own scheme, only when the signer is on the same phone. Put nothing secret in it.

## 2. Open it, or show it

- Same phone: open `https://favillakey.io/connect/#<the whole request, percent-encoded>`. The
  part after `#` never leaves the phone, so our site does not see it even if the app is missing.
- Another device: show the `nostrconnect://` request itself as a QR code, without `callback`.
  Draw it large and keep it short: one or two relays, `secret` and `name`, and leave out `perms`,
  `url` and `image`. A long request makes a dense code. A phone still reads it; the KEY's own
  small camera, used on Wi-Fi, may not.

## 3. What the owner does

ALLOW in the Favilla app, then ENTER on the KEY, which shows your app's name. That is once.
After it, the KEY signs by the mode the owner has chosen: Manual asks for each event, Auto does not.

## 4. Take the answer

A kind 24133 event tagged to your client pubkey, NIP-44 sealed: `{"id":...,"result":"<your secret>"}`.
- **Check that `result` is your secret.** Anyone can send you an event; `ack` proves nothing here.
- The event's author is the remote signer pubkey. It is **not** the owner's: each app gets its own.
  Call `get_public_key` for the owner's.
- Your app may have been asleep: on coming back, reconnect and ask the relays for events since the
  request. If nothing is there, open the same request again.
- Send `switch_relays` once, and use the list if you get one.

Then `sign_event`, `nip44_encrypt`, `nip44_decrypt`, `nip04_encrypt` and `nip04_decrypt`. Allow at
least 90 seconds: in Manual mode a person is reading it on the KEY. If the owner removes your app,
requests go unanswered; offer to sign in again.

There is no way in without the owner's ENTER over Bluetooth, and no list of approved developers.

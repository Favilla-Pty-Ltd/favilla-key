# The passphrase card

A BIP-39 passphrase of seven words on one card the size of a credit card, which the KEY makes and reads back with its
camera. Since 11jw (1 January 2027). Print the card with `tools/make_passphrase_card.py`.

## The words

- Six words drawn at random from the BIP-39 English list: 66 bits. The randomness is `generateSeedEntropy`
  (`src/seed_entropy.h`): the secure chip's, hashed with the main chip's. If the secure chip gives none, no words are made.
- A seventh, the check word. It is worked out from the other six, so it adds nothing to guess. It is there to catch a word
  written or read wrong: 2047 wrong words in 2048 do not fit it.
- The passphrase is all seven words in full, lowercase, one space between, nothing before or after. Any other wallet takes
  that text. It needs to know nothing about the check word.

### From dice

NEW FROM DICE (11jz) makes the six words from 30 rolls of a die and nothing else: no randomness of the KEY's goes in, so the
words are as good as the rolls. 30 rolls are 77 bits, more than the 66 the words hold.

Write the rolls as digits with nothing between them and take SHA-256 of that text. The first 66 bits, 11 at a time, are the
six words' places in the list. This is the seed's own dice rule (`src/dice_entropy.h`), cut shorter. The check word follows
as below. Example: `314153265351413263415265341256` gives `room prosper atom word push afford` and `gauge`.

`tools/passphrase_from_dice.py` does the same away from the KEY. Check the KEY with rolls made up for the test. Rolls typed
into a computer are no longer secret, and neither are their words. The KEY refuses rolls that look typed (a run of eight, one
face far too often, two faces never seen), which honest dice do less than 1 time in 400.

The card holds the first 4 letters of each word, which is enough to tell every word in the list apart.

## The check word

Take each word's place in the list, counted from 0, as 11 bits. Join the six, top bit first, and add six zero bits: 9 bytes.
The check word's place is the first 11 bits of SHA-256(`FAVILLA-PASSPHRASE-V1` followed by those 9 bytes).

Example: `dynamic cake little detail world fix` gives `blood`. The KEY's code is `scCheckWord` in `src/seed_card_core.h`;
`tools/make_passphrase_card.py` has the same rule written separately, and `harness/seed_card` holds the two to each other.

## On the KEY

- BITCOIN, Settings, Passphrase: NEW PASSPHRASE and NEW FROM DICE show the words, read the card back and compare it. TEST A CARD reads a
  card and says whether its check word fits. Nothing is saved or logged.
- SCAN CARD is offered wherever the KEY asks for a passphrase. If the check word does not fit it says so; an owner who chose
  all seven words can hold ENTER to use them as they are.

The check word also settles a near thing. Where it does not fit and the reader was not sure of a word (an O that could be a
D), the next closest reading that makes it fit is taken and shown as "not sure" (`scFixByCheck`). On 400 drawn cards the
first reading was fully right on 382 and right on all 400 after this. Handwriting on paper will differ.

## The fingerprint

It depends on the seed, which the main chip does not have.

- A wallet that asks for its passphrase each time: the signer works it out after the BTC PIN. The signer then holds the new
  passphrase, so the KEY locks. This counts as one of the signer's five passphrase tries until it is next powered off.
- Any other wallet was sealed with its passphrase already in it. The owner enters the seed words once, by camera or buttons.
  They are on the main chip while the number is worked out, as they are during Restore, and are wiped after it. This is
  refused while USB data is on. BITCOIN mode has its radios off.

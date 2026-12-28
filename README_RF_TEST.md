# Favilla KEY: radio and EMC test sheet for the lab

For a test lab running the KEY on its own. Firmware: the lab build
`favilla_key_fido_rftest`, drop 11gb (27 Nov 2026) or later. It is the
release firmware plus two lab pages. Not for shipping.

## 1. The product

| | |
|---|---|
| Product | Favilla KEY, model FK V4 2026-09 |
| What it is | Hand-held hardware signer, battery powered, USB-C for charging and data |
| Radio module | Espressif ESP32-S3-WROOM-1U (FCC ID 2AC7Z-ESPS3WROOM1U) |
| Antenna | Taoglas FXP75.07.0045B flexible PCB antenna, 0.84 dBi peak gain, on about 40 mm of coax to the module's U.FL connector, mounted inside the back glass |
| Radios | One 2.4 GHz radio, shared by Wi-Fi and Bluetooth LE (time-shared, never at the same instant) |

| | Wi-Fi | Bluetooth LE |
|---|---|---|
| Standard | 802.11 b/g/n, 20 MHz channels only | Bluetooth 5, 1M PHY in these tests |
| Channels | 1 to 13 | 0 to 39 (2402 to 2480 MHz); advertising on 37, 38, 39 |
| Output power | Capped at 8.5 dBm on every radio start | +9 dBm, set and read back on every Bluetooth start |
| EIRP (with 0.84 dBi) | about 9.3 dBm | about 9.8 dBm |

## 2. The units

| Unit | Use | Notes |
|---|---|---|
| A: continuous transmission | RF test page (section 4) | |
| B: normal operation | EMC tests page (section 5) | |
| C: conducted (if asked for) | RF test page, power measured by cable | Antenna replaced by a U.FL to SMA cable. Tell us before shipping |

All units come charged, with the lab build installed, a test wallet set up,
and **Bluetooth** mode selected.

- **Test PIN:** `[test PIN, filled in before shipping]`
- The PIN unlocks a throwaway test wallet. It guards nothing.
- Wrong PINs: after the third in a row the KEY makes you wait (1 minute, then
    longer), and after the ninth it stops taking the PIN. If either happens, stop
    and contact us.

## 3. Getting to the lab pages

1. **KEY:** power it on.
2. **KEY:** choose **NOSTR** on the first screen.
3. **KEY:** enter the test PIN.
4. **KEY:** choose **LAB MODE** on the main menu (bottom right).

**Lab mode: switching between Wi-Fi, Bluetooth and camera + screen**

| Row | Radios | Opens |
|---|---|---|
| WI-FI | Wi-Fi only (Hotspot) | RF test page, Wi-Fi rows |
| BLUETOOTH | Bluetooth only | RF test page, Bluetooth rows |
| CAMERA + SCREEN | None | Camera on with the live preview on the screen |
| EMC TESTS | As the mode in use | EMC tests page (section 5) |

- The tick marks the mode the KEY is in now. Choosing it opens its page.
- Choosing another mode asks to restart. Choose **Restart**, then after the
    restart choose NOSTR, enter the PIN, open **LAB MODE** and choose the
    same row again.
- Wi-Fi and Bluetooth are never on together in this build (EMC mode G is
    not available).
- The RF test and EMC tests pages are also in **Settings > Device > Advanced**.

Buttons:

- **Top two buttons:** scroll up and down.
- **ENTER (bottom right):** choose.
- **BACK (bottom left):** stop or leave.

## 4. RF test page (unit A or C)

| Row | What it does |
|---|---|
| CHANNEL | Wi-Fi channel: 1, 6, 11 or 13 |
| MODE | 11b 1 Mbps, 11g 6 Mbps, 11g 54 Mbps, 11n MCS0, 11n MCS7 |
| TRANSMIT | Wi-Fi transmit on the channel: 1064-byte frames, pseudo-random payload, back to back, 8.5 dBm |
| RECEIVE | Wi-Fi receive only on the channel; shows packets heard |
| BLE LOW | Bluetooth transmit, channel 0, 2402 MHz |
| BLE MID | Bluetooth transmit, channel 19, 2440 MHz |
| BLE HIGH | Bluetooth transmit, channel 39, 2480 MHz |
| BLE RX LOW | Bluetooth receive only, channel 0, 2402 MHz |
| BLE RX MID | Bluetooth receive only, channel 19, 2440 MHz |
| BLE RX HIGH | Bluetooth receive only, channel 39, 2480 MHz |
| STOP | Radio off |

- **Wi-Fi transmit duty:** about 100 % at 1 and 6 Mbps, about 50 % at 54 Mbps
    and MCS7.
- **Bluetooth transmit rows:**
    - The controller's LE transmitter test: 1M PHY, 255-byte PRBS9 payload, one
    packet every 2.5 ms (2.12 ms on air, about 85 % duty), +9 dBm.
    - The screen shows the channel, the frequency and the power read back.
- **Bluetooth receive rows:**
    - The controller's LE receiver test: 1M PHY, standard modulation index.
    - The radio listens on the channel and transmits nothing.
- **During any Bluetooth row** Wi-Fi is off.
- **Leaving:** BACK stops the radio and offers **Restart KEY**. The page is
    left by restarting only.

## 5. EMC tests page (unit B)

| Mode | What it does | Leave |
|---|---|---|
| A Hold screen | Idle dim, auto-sleep and hotspot idle-off off until restart. Turn on first | ENTER again |
| B Display stress | Every pixel redrawn every frame, full backlight | BACK |
| C Camera live | Camera on with the live preview | BACK |
| D Radio traffic | 1200-byte UDP broadcasts on the KEY's own hotspot, 8.5 dBm. Wi-Fi mode only (LAB MODE > WI-FI) | BACK |
| E Charging | Battery page with live current; plug in USB | BACK |
| F BLE advertising | The KEY's normal Bluetooth advertising ("Favilla KEY", connectable) held at 20 to 30 ms on channels 37, 38, 39, +9 dBm | BACK |
| G BLE + Wi-Fi | Not available in this build | |

- **Suggested sweep (Bluetooth mode):** A on, then the idle home screen; B; C;
  F; E with USB in.
- **Immunity:** the counter on C and the timer on F show an upset.
- **Charging:** the KEY ships without a power supply. Use a clean bench supply.

## 6. Not in this build

- An unmodulated carrier (CW), and 100 % duty transmission at the 11n rates
    or on Bluetooth. Both need Espressif's own certification test firmware. Ask
    if your test plan needs them.

## 7. Serial log (optional)

Connect USB-C to a PC; the KEY appears as a USB serial port (any baud rate).
Lines worth noting in the report:

- `[RFDIAG] BLE TX req=+9 dBm ... got default=+9 adv=+9 scan=+9 dBm`
- `[RFTEST] BLE TX 2440 MHz (channel 19) PRBS9 255 B 1M PHY, +9 dBm: rc 0`
- `[RFTEST] BLE RX 2440 MHz (channel 19) 1M PHY, receive only: rc 0`
- `[RFTEST] TX ch N <mode>`, `[RFTEST] RX ch N`, `[RFTEST] stop`
- `[EMC] F BLE advertising`

# KEYPQ1: testing the first boards

One list, in order, from every note in issue #112 (and #154, #158, #171). Made 29 December 2026 for the 5 test boards.

- **MUST PASS**: a fail here can change the board, a part or its placement. All of them pass before the 100 are ordered.
- **CAN WAIT**: firmware, speed or setup. It cannot change the board, so it does not hold the order.
- Tests 1 to 8 on **all 5** boards. The rest on **2** boards, so one lucky board does not decide it.
- Stop at the first MUST PASS that fails. Write the reading down even when it passes.
- **Never on these boards:** steps 9 to 11 of `g0/boot/PROVISIONING.md`, the KEY's Settings > Readout lock, or a Secure
  Boot build. Those are permanent.

Needs: a bench supply with adjustable voltage and a current limit, a multimeter with diode test, the ST-LINK with its
Tag-Connect cable, a USB-C cable, a PKCELL battery, and a screen, camera, antenna and motor.

## A. Nothing connected: no battery, no USB

1. **MUST PASS. Look at the parts.**
   - U5 (the 3.3 V regulator, 5 legs): the side with 3 legs is on the right, seen with the board's top edge up as in KiCad,
     and pin 1 is at the bottom right, by the white triangle. JLCPCB's preview had it turned 90 degrees.
   - U3 (the signer): its dot is on the pin 1 mark.
   - D8 and U18 are fitted. Both were short at the order and may be the swap parts.
2. **MUST PASS. Battery protection, diode test.** Red probe on GND, black probe on BATT-.
   - Right: open, or well above 1 V.
   - Wrong: about 0.5 to 0.6 V. That is the old fault (0.567 V on the boards before this one). Do not fit a battery.
3. **MUST PASS. No shorts.** Resistance from 3V3 to GND, from BATT+ to BATT-, and from BATT+ to GND. None near 0 ohm.

## B. Bench supply in place of the battery: no USB, chips still blank

4. **MUST PASS. First power.** Supply at 3.80 V, limit 200 mA, off. Plus to BATT+, minus to BATT-. Switch on.
   - Right: nothing warms up, and BATT- to GND reads under 0.05 V.
   - If 3V3 reads 0 V: the protection chip may be waiting for a charger. Touch a wire from BATT- to GND for one second. If
     that starts it, write it down: every new KEY would need it (or a moment on USB) when its battery is fitted.
5. **MUST PASS. 3V3 pad to GND:** 3.25 to 3.35 V.
6. **MUST PASS. The empty-battery cut-off.** Meter from BATT- to GND. Turn the supply down slowly from 3.80 V. Stop at 2.0 V.
   - Right: between 2.3 and 2.6 V the board switches off and BATT- to GND jumps from about 0 to a clear voltage.
   - Wrong: it is still about 0 at 2.2 V. The cut-off does not work, whatever 3V3 does.
   - Turn the supply back up to 3.80 V. The board comes back, if need be with the wire of test 4.
7. **MUST PASS. The overcharge trip.** Meter from BATT- to U8 pin 4 (its OC gate). Turn the supply up slowly from 3.80 V.
   Stop at 4.40 V.
   - Right: at about 4.3 V, pin 4 drops from near the supply voltage to about 0. It comes back below about 4.1 V.
   - Set the supply back to 3.80 V, switch it off and take it away before any USB goes in.

## C. USB, then a real battery

8. **MUST PASS. USB alone, no battery.** 3V3 is 3.25 to 3.35 V with the plug in either way up. Nothing warms up.
9. **MUST PASS. Charge current.** A battery between 3.6 and 3.9 V, the meter in series with BATT+, USB in.
   - Right: 240 to 295 mA. The battery's limit is 300 mA.

## D. The signer, over the ST-LINK

Battery or USB stays on: the ST-LINK does not power the board. In a new PowerShell window on the PC (not one where
`PLATFORMIO_CORE_DIR` is set), get the code, go to the signer's folder and build it. Nothing is flashed yet:

```
cd C:\dev\favilla-key-firmware
```

```
git fetch
```

```
git checkout bitcoin-menus
```

```
git pull
```

```
cd g0
```

```
& "$env:USERPROFILE\.platformio\penv\Scripts\pio.exe" run -e u375
```

10. **MUST PASS. The ST-LINK finds the chip, and its option bytes are saved.** Copy the whole output into the log. It also
    gives the exact names for the rest of `PROVISIONING.md`.
    ```
    & "$env:USERPROFILE\.platformio\penv\Scripts\pio.exe" run -e u375 -t showoptions
    ```
11. **MUST PASS. Set the boot pin, before the first flash.** Run test 10 again after it: nSWBOOT0 is 0, nBOOT0 is 1, BOR_LEV is 0.
    ```
    & "$env:USERPROFILE\.platformio\penv\Scripts\pio.exe" run -e u375 -t bootpin
    ```
12. **MUST PASS. Flash the signer.** It has to end with the download verified.
    ```
    & "$env:USERPROFILE\.platformio\penv\Scripts\pio.exe" run -e u375 -t upload
    ```
13. **MUST PASS. Cold start.** Take the ST-LINK, USB and battery off, wait 15 seconds, put the battery on. D8, the signer's
    light, comes on for a moment and goes out. Do it 10 times: it is the proof that the boot pin is ignored.

## E. The main chip, and both together

In a second PowerShell window on the PC. The light-sleep build, as on the other KEYs. Never the release or `favilla_key_pm` build: those are for Secure Boot.

```
$env:PLATFORMIO_CORE_DIR="C:\pio-fido-pm"
```

```
cd C:\dev\favilla-key-firmware
```

```
C:\pio-fido\penv\Scripts\pio.exe run -e favilla_key_fido_pm
```

```
C:\pio-fido\penv\Scripts\pio.exe run -e favilla_key_fido_pm -t upload
```

14. **MUST PASS. Flash the main chip,** with the last line above. If the PC does not find it, hold S1 while plugging the USB in.
15. **MUST PASS. The start-up log, and every chip answers.** Open the serial monitor (first line) and restart the KEY. Then
    type the second line: 6 of 6, PASS.
    ```
    C:\pio-fido\penv\Scripts\pio.exe device monitor
    ```
    ```
    i2c scan
    ```
    - `[G0] self-test v34`, with every test passed.
    - `[SIGNER] STM32U375 option bytes`: boot pin ignored (right), brown-out level 0, read protection AA, press rule on.
    - `[G0] SE power: ENA HIGH`.
16. **MUST PASS. ENTER reaches both chips.** In the serial monitor, type the line below, then press ENTER on the
    KEY 20 times in the 20 seconds. Both counts agree and it says PASS.
    ```
    press pins
    ```
17. **MUST PASS. ENTER at the main chip.** Meter from R35 (the end on BTN_1) to GND while ENTER is held: 0.6 V or less. The
    chip needs less than about 0.8 V.
18. **MUST PASS. The other three buttons,** 20 presses each, and ENTER wakes the KEY from sleep 10 times out of 10.
19. **MUST PASS. The two left buttons cut the power to both chips.** Hold them, start again: `[G0] boot evidence` shows a new
    uptime of a few seconds and POWER.
20. **MUST PASS. Screen, camera and motor.** The picture is clean, the camera reads a QR code, and Settings > Device > Advanced
    > Haptic cal passes. The boards before this one had too small a capacitor on the motor chip.
21. **MUST PASS. Radio.** Wi-Fi and Bluetooth, each beside a KEY that has the old board, same place and antenna: no worse.
22. **MUST PASS. Battery meter.** Settings > Device > Battery against the meter in series: within 5 per cent, on battery and
    charging. The sense tracks were moved on this board.
23. **MUST PASS. Sleep current.** Battery only, USB out, meter in series, KEY asleep: 0.6 mA or less. The board before it
    reads 0.51 mA. This also proves the signer sleeps and cuts the secure element's power.
24. **MUST PASS. Motion lock, and USB to a phone and a computer** with the KEY already on, plugged in three times each.

## F. A whole KEY

25. **MUST PASS. Set up a new wallet** with test words, all three PINs. Then battery off for 15 seconds and on: the PINs open
    it, so the signer kept its keys.
26. **MUST PASS. One press signs, in each mode.** A Nostr post (Manual), a small Bitcoin payment, a passkey sign-in, a new passkey, a
    password and a one-time code. D8 lights while the signer works.
27. **MUST PASS. No press, no signature.** NOSTR, unlocked, signing mode Manual. It says PASS at the end.
    ```
    press test
    ```
28. **MUST PASS. A battery pull is a new start, a restart is not.** In NOSTR, flash the main chip
    again (test 14): the log says `door memory: NOSTR`. Then battery and USB off for 15 seconds: it asks for the mode again.
29. **MUST PASS. A day of use.** One board runs on battery and charger for 24 hours, with no freeze, no heat and no missed signer.

## G. After the order

30. **CAN WAIT. Restore** from the test words after a wipe, with addresses, npub and passkeys the same.
31. **CAN WAIT. Power cut in the middle of a PIN.** Pull the battery just as ENTER confirms a PIN, 20 times. The signer must
    answer at every start, and the wrong-PIN count never goes down by itself.
32. **CAN WAIT. Speed,** the table in issue #112 (22 Dec 2026): U375 against G0, at 100 kHz and then 400 kHz.
33. **CAN WAIT. How low 3V3 can be pulled** with every load on and a flat battery (#158).
34. **CAN WAIT. The locked bootloader with the test key.** Needed before any of the 100 is set up, not before the order.
    On ONE board, never the only good one: steps 1 to 8 of `PROVISIONING.md`. The report must be right for what is set,
    and a changed image must not start.
35. **CAN WAIT. A signer update,** with the bootloader in place, from the KEY: PIN, fingerprint, ENTER, restart. Then once with the power cut halfway.
36. **CAN WAIT. The readout lock's register** after a write and before a power cycle. Only on a board that is to be given up.
37. **CAN WAIT. Bootloader steps 9 to 11** (the permanent locks). Not on the test boards.
38. **CAN WAIT. Charging in the cold and the heat:** it stops outside the battery's range.

Not covered by a test here: a short circuit across a real battery, and radio emissions (the lab's job).

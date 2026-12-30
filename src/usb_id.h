// usb_id.h: what the KEY calls itself on USB and Bluetooth. The ONE place for it.
//
// 0x8475 is ours: given to Favilla Pty Ltd by Espressif for the Favilla KEY on
// 30 Dec 2026 (espressif/usb-pids issue 551, allocated-pids.txt; our issue #179).
// One product, one ID: USB and Bluetooth say the same. Another product needs its own.
#pragma once
#include <stdint.h>

// Espressif's vendor ID. Keep it: tools/flasher/favilla_updater.py and
// tools/attest_read.py find the KEY by it, and the chip's own loader uses it.
#define FAVILLA_USB_VID           0x303A
#define FAVILLA_USB_PID           0x8475
#define FAVILLA_BT_PID            FAVILLA_USB_PID   // the PnP ID (ble_kbd.h)
#define FAVILLA_USB_PRODUCT       "Favilla KEY"
#define FAVILLA_USB_MANUFACTURER  "Favilla"

// The same serial number on every KEY, on purpose. The Arduino core sends the
// chip's MAC address when it is left alone OR set to "", so a computer could tell
// one KEY from another each time it is plugged in. Having none at all is no good
// either: Chrome keeps an extension's permission for a HID device only if it has a
// serial number and a product name, so the browser extension would ask again after
// every replug. Two KEYs in one PC therefore show the same number.
#define FAVILLA_USB_SERIAL        "1"

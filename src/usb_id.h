// usb_id.h: what the KEY calls itself on USB and Bluetooth. The ONE place for it.
//
// WHEN ESPRESSIF GIVES US OUR PRODUCT ID: change FAVILLA_USB_PID below, and
// FAVILLA_BT_PID to the same number (one product, one ID; see issue #179).
// Nothing else holds either number.
#pragma once
#include <stdint.h>

// Espressif's vendor ID. Keep it: tools/flasher/favilla_updater.py and
// tools/attest_read.py find the KEY by it, and the chip's own loader uses it.
#define FAVILLA_USB_VID           0x303A
#define FAVILLA_USB_PID           0x1F01   // BENCH ONLY: not given to us by Espressif
#define FAVILLA_BT_PID            0x1F02   // BENCH ONLY: Bluetooth's PnP ID (ble_kbd.h), never on USB
#define FAVILLA_USB_PRODUCT       "Favilla KEY"
#define FAVILLA_USB_MANUFACTURER  "Favilla"

// The same serial number on every KEY, on purpose. The Arduino core sends the
// chip's MAC address when it is left alone OR set to "", so a computer could tell
// one KEY from another each time it is plugged in. Having none at all is no good
// either: Chrome keeps an extension's permission for a HID device only if it has a
// serial number and a product name, so the browser extension would ask again after
// every replug. Two KEYs in one PC therefore show the same number.
#define FAVILLA_USB_SERIAL        "1"

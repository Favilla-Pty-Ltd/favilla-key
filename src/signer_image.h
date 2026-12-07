// signer_image.h: the signed U375 signer image this ESP32 release carries
// (Dec 2026, issue #112, owner's ruling: option A). Made by
// tools/embed_signer.py from the Forge-signed favilla_u375 image; empty (length
// 0) in a build that carries none, and on every G0 KEY nothing uses it.
#pragma once
#include <stdint.h>
#include <stddef.h>
extern const uint8_t SIGNER_IMAGE[];
extern const size_t  SIGNER_IMAGE_LEN;

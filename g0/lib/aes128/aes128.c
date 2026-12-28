/* AES-128 for the SE05x session layer (lib/scp03): the same tiny-AES-c source as lib/tinyaes, compiled a
 * second time with a 128-bit key and AES128_ names, so the two key sizes sit side by side in one image.
 * There is no AES code in this file. lib/tinyaes/aes.c is the original, unchanged (tools/check_vendored.sh). */
#include "aes128.h"

#define _AES_H_            /* aes128.h stands in for aes.h */
#define CBC 1
#define ECB 1
#define CTR 0
#define AES_ctx                 AES128_ctx
#define AES_BLOCKLEN            AES128_BLOCKLEN
#define AES_KEYLEN              AES128_KEYLEN
#define AES_keyExpSize          AES128_keyExpSize
#define AES_init_ctx            AES128_init_ctx
#define AES_init_ctx_iv         AES128_init_ctx_iv
#define AES_ctx_set_iv          AES128_ctx_set_iv
#define AES_ECB_encrypt         AES128_ECB_encrypt
#define AES_ECB_decrypt         AES128_ECB_decrypt
#define AES_CBC_encrypt_buffer  AES128_CBC_encrypt_buffer
#define AES_CBC_decrypt_buffer  AES128_CBC_decrypt_buffer
#include "../tinyaes/aes.c"

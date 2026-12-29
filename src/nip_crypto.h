#pragma once
// =============================================================================
// nip_crypto.h - Nostr message encryption (NIP-04, NIP-44) and the hashing,
// HKDF, ChaCha20 and base64 it is built on. Was secp256k1.h until 25 Dec 2026
// (issue #160): the curve maths that lived here is bitcoin-core's library now,
// behind curve.h.
// =============================================================================

#include <stdint.h>
#include "fav_wipe.h"
#include "curve.h"
#include <string.h>
#include <Arduino.h>
#include <mbedtls/sha256.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#ifndef ESP_PLATFORM
#include <stdlib.h>
#endif

static void tagged_hash(const char *tag, const uint8_t *data, size_t dlen, uint8_t out[32]) {
    uint8_t th[32];
    mbedtls_sha256((const uint8_t *)tag, strlen(tag), th, 0);
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, th, 32);
    mbedtls_sha256_update(&ctx, th, 32);
    mbedtls_sha256_update(&ctx, data, dlen);
    mbedtls_sha256_finish(&ctx, out);
    mbedtls_sha256_free(&ctx);
}


static const char B64T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static inline int b64v(char c) {
    if (c>='A'&&c<='Z') return c-'A';
    if (c>='a'&&c<='z') return c-'a'+26;
    if (c>='0'&&c<='9') return c-'0'+52;
    if (c=='+') return 62; if (c=='/') return 63; return -1;
}
static String b64_enc(const uint8_t *d, size_t len) {
    String o; o.reserve(((len+2)/3)*4+1);
    for (size_t i=0; i<len; i+=3) {
        uint32_t b=((uint32_t)d[i]<<16)|(i+1<len?(uint32_t)d[i+1]<<8:0)|(i+2<len?d[i+2]:0);
        o+=B64T[(b>>18)&0x3F]; o+=B64T[(b>>12)&0x3F];
        o+=(i+1<len)?B64T[(b>>6)&0x3F]:'=';
        o+=(i+2<len)?B64T[b&0x3F]:'=';
    }
    return o;
}
static size_t b64_dec(const String &in, uint8_t *out, size_t cap) {
    size_t n=in.length(), ol=0;
    for (size_t i=0; i<n; i+=4) {
        int v0=b64v(in[i]), v1=(i+1<n)?b64v(in[i+1]):-1;
        int v2=(i+2<n&&in[i+2]!='=')?b64v(in[i+2]):0;
        int v3=(i+3<n&&in[i+3]!='=')?b64v(in[i+3]):0;
        if (v0<0||v1<0) break;
        uint32_t b=((uint32_t)v0<<18)|((uint32_t)v1<<12)|((uint32_t)v2<<6)|v3;
        if (ol<cap) out[ol++]=(b>>16)&0xFF;
        if (i+2<n&&in[i+2]!='='&&ol<cap) out[ol++]=(b>>8)&0xFF;
        if (i+3<n&&in[i+3]!='='&&ol<cap) out[ol++]=b&0xFF;
    }
    return ol;
}

// -----------------------------------------------------------------------------
// nostr_ecdh — identity-key ECDH, routed to the isolated signer (STM32G0)
//
// Every NIP-04 / NIP-44 operation below used to run ECDH here with the Nostr
// scalar unwrapped into ESP32 RAM. That scalar now never enters this processor:
// it is sealed under K_G0 on the G0, so the shared secret has to be computed
// there. g0_init() (g0_signer.cpp) installs g_nostr_ecdh_hook = g0_ecdh; until
// it does, this FAILS CLOSED rather than falling back to RAM ECDH.
//
// The `priv` argument is kept so the nip04_/nip44_ signatures are unchanged,
// but it is IGNORED — callers pass nullptr. There is deliberately no
// "priv != nullptr -> local ECDH" fallback: that would be a silent RAM path
// for the identity key the moment anyone reintroduced a scalar buffer.
//
// Keys that do live on this chip (session pairing, a pairing's own bunker key)
// use curve_ecdh_x() directly.
// -----------------------------------------------------------------------------
extern bool (*g_nostr_ecdh_hook)(const uint8_t peer_xonly32[32], uint8_t shared[32]);
static inline bool nostr_ecdh(const uint8_t * /*priv_unused*/,
                              const uint8_t xpub32[32], uint8_t shared[32]) {
    if (!g_nostr_ecdh_hook) {
        Serial.println("[ECDH] nostr_ecdh: isolated signer hook not installed - refusing");
        return false;
    }
    return g_nostr_ecdh_hook(xpub32, shared);
}

// 11hf (#91): the NIP-04 / NIP-44 cores take the shared X (or the NIP-44
// conversation key) from the caller: the identity-key wrappers below get it
// from the G0 as before; a pairing's own bunker key (bunker_key.h) computes it
// on the ESP32 with curve_ecdh_x.
inline String nip04_encrypt_sh(const uint8_t sh[32], const char *pt, const uint8_t *iv16) {
    size_t pl=strlen(pt), pad=((pl/16)+1)*16;
    uint8_t *buf=(uint8_t*)malloc(pad); if (!buf) return "";
    memcpy(buf,pt,pl); uint8_t p=(uint8_t)(pad-pl); memset(buf+pl,p,p);
    uint8_t *ct=(uint8_t*)malloc(pad); if (!ct){free(buf);return"";}
    mbedtls_aes_context aes; mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes,sh,256);
    uint8_t iv2[16]; memcpy(iv2,iv16,16);
    mbedtls_aes_crypt_cbc(&aes,MBEDTLS_AES_ENCRYPT,pad,iv2,buf,ct);
    mbedtls_aes_free(&aes); free(buf);
    String r=b64_enc(ct,pad)+"?iv="+b64_enc(iv16,16);
    free(ct); return r;
}
inline String nip04_encrypt_raw(const uint8_t *priv, const uint8_t *xpub,
                                 const char *pt, const uint8_t *iv16) {
    uint8_t sh[32]; if (!nostr_ecdh(priv,xpub,sh)) return "";
    String r = nip04_encrypt_sh(sh, pt, iv16); memset(sh, 0, 32); return r;
}
inline String nip04_decrypt_sh(const uint8_t sh[32], const char *ciphertext) {
    String s=ciphertext; int idx=s.indexOf("?iv="); if (idx<0) return "";
    String b64ct=s.substring(0,idx), b64iv=s.substring(idx+4);
    uint8_t iv[16]; if (b64_dec(b64iv,iv,16)<16) return "";
    size_t cap=((b64ct.length()/4)+1)*3;
    uint8_t *c=(uint8_t*)malloc(cap); if (!c) return "";
    size_t cl=b64_dec(b64ct,c,cap);
    if (!cl||cl%16) { free(c); return ""; }
    uint8_t *pl=(uint8_t*)malloc(cl+1); if (!pl){free(c);return"";}
    mbedtls_aes_context aes; mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes,sh,256);
    uint8_t iv2[16]; memcpy(iv2,iv,16);
    mbedtls_aes_crypt_cbc(&aes,MBEDTLS_AES_DECRYPT,cl,iv2,c,pl);
    mbedtls_aes_free(&aes); free(c);
    uint8_t pad=pl[cl-1]; if (pad>16) pad=0;
    pl[cl-pad]=0;
    String res=(char*)pl; free(pl); return res;
}
inline String nip04_decrypt_raw(const uint8_t *priv, const uint8_t *xpub, const char *ciphertext) {
    if (!strstr(ciphertext, "?iv=")) return "";   // as before: no ECDH for a malformed payload
    uint8_t sh[32]; if (!nostr_ecdh(priv,xpub,sh)) return "";
    String r = nip04_decrypt_sh(sh, ciphertext); memset(sh, 0, 32); return r;
}

#define ROTL32(v,n) (((v)<<(n))|((v)>>(32-(n))))
#define QR(a,b,c,d) \
  a+=b;d^=a;d=ROTL32(d,16);c+=d;b^=c;b=ROTL32(b,12); \
  a+=b;d^=a;d=ROTL32(d,8); c+=d;b^=c;b=ROTL32(b,7);
static void cc20_block(const uint32_t *st, uint8_t *out) {
    uint32_t x[16]; memcpy(x,st,64);
    for (int i=0;i<10;i++){
        QR(x[0],x[4],x[8], x[12]); QR(x[1],x[5],x[9], x[13]);
        QR(x[2],x[6],x[10],x[14]); QR(x[3],x[7],x[11],x[15]);
        QR(x[0],x[5],x[10],x[15]); QR(x[1],x[6],x[11],x[12]);
        QR(x[2],x[7],x[8], x[13]); QR(x[3],x[4],x[9], x[14]);
    }
    for (int i=0;i<16;i++) {
        uint32_t v=x[i]+st[i];
        out[i*4]=(uint8_t)v; out[i*4+1]=(uint8_t)(v>>8);
        out[i*4+2]=(uint8_t)(v>>16); out[i*4+3]=(uint8_t)(v>>24);
    }
}
static void cc20_xor(const uint8_t *key, const uint8_t *n12, uint32_t ctr,
                     const uint8_t *in, uint8_t *out, size_t len) {
    uint32_t st[16];
    st[0]=0x61707865; st[1]=0x3320646e; st[2]=0x79622d32; st[3]=0x6b206574;
    for (int i=0;i<8;i++) st[4+i]=(uint32_t)key[i*4]|((uint32_t)key[i*4+1]<<8)|
                                   ((uint32_t)key[i*4+2]<<16)|((uint32_t)key[i*4+3]<<24);
    st[12]=ctr;
    for (int i=0;i<3;i++) st[13+i]=(uint32_t)n12[i*4]|((uint32_t)n12[i*4+1]<<8)|
                                    ((uint32_t)n12[i*4+2]<<16)|((uint32_t)n12[i*4+3]<<24);
    uint8_t ks[64];
    for (size_t d=0; d<len; d+=64, st[12]++) {
        cc20_block(st,ks);
        size_t c=len-d<64?len-d:64;
        for (size_t j=0;j<c;j++) out[d+j]=in[d+j]^ks[j];
    }
}

static void hmac_sha256(const uint8_t *k,size_t kl,const uint8_t *d,size_t dl,uint8_t *out){
    mbedtls_md_context_t c; mbedtls_md_init(&c);
    mbedtls_md_setup(&c,mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),1);
    mbedtls_md_hmac_starts(&c,k,kl);
    mbedtls_md_hmac_update(&c,d,dl);
    mbedtls_md_hmac_finish(&c,out);
    mbedtls_md_free(&c);
}
static void hkdf_extract(const uint8_t *salt,size_t sl,const uint8_t *ikm,size_t il,uint8_t *prk){
    hmac_sha256(salt,sl,ikm,il,prk);
}
static void hkdf_expand(const uint8_t *prk,size_t pl,const uint8_t *info,size_t il,uint8_t *out,size_t olen){
    uint8_t T[32]={0}; size_t done=0; uint8_t ctr=1;
    mbedtls_md_context_t c; mbedtls_md_init(&c);
    mbedtls_md_setup(&c,mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),1);
    while (done<olen) {
        mbedtls_md_hmac_starts(&c,prk,pl);
        if (ctr>1) mbedtls_md_hmac_update(&c,T,32);
        if (il)    mbedtls_md_hmac_update(&c,info,il);
        mbedtls_md_hmac_update(&c,&ctr,1);
        mbedtls_md_hmac_finish(&c,T);
        size_t cp=olen-done<32?olen-done:32; memcpy(out+done,T,cp);
        done+=cp; ctr++;
    }
    mbedtls_md_free(&c);
}

// nip44_padded: original size (PWA-compatible, used by nip_encrypt/nip_decrypt pair)
static size_t nip44_padded(size_t msglen) {
    // V-2 fix: the padded buffer also carries a 2-byte length prefix, so the
    // returned size must include it (was missing +2 -> 1-2 byte heap overflow
    // when msglen landed on a chunk boundary). Now matches nip44_padded_spec.
    if (msglen<=32) return 34;
    uint32_t v=(uint32_t)(msglen-1); int lz=__builtin_clz(v);
    uint32_t np=1u<<(32-lz); size_t chunk=(np<=256)?32:(size_t)(np/8);
    return chunk*((msglen-1)/chunk+1) + 2;
}

// nip44_padded_spec: NIP-44 v2 spec-compliant size (+2 for length prefix)
// Used by nip44_encrypt_bunker for interop with standard clients (Coracle, Nostrudel etc.)
static size_t nip44_padded_spec(size_t msglen) {
    if (msglen<=32) return 34;
    uint32_t v=(uint32_t)(msglen-1); int lz=__builtin_clz(v);
    uint32_t np=1u<<(32-lz); size_t chunk=(np<=256)?32:(size_t)(np/8);
    return chunk*((msglen-1)/chunk+1) + 2;
}
static void nip44_ck_from_shared(const uint8_t sh[32], uint8_t ck[32]){
    const uint8_t salt[]="nip44-v2"; hkdf_extract(salt,8,sh,32,ck);
}
static bool nip44_conv_key(const uint8_t *op,const uint8_t *tp,uint8_t *ck){
    uint8_t sh[32]; if (!nostr_ecdh(op,tp,sh)) return false;
    nip44_ck_from_shared(sh, ck); memset(sh, 0, 32); return true;
}
// Set by nip44_decrypt when the last payload carried MORE than the NIP-44
// maximum of 65535 plaintext bytes (the 2-byte length prefix had wrapped).
// Some clients (seen: Nostrich, a 97 KB kind:3 sign_event, 7 Oct 2026) do not
// enforce the limit; the true length is recovered from the ciphertext size.
// The NIP-46 responder reads this to answer such a client in the same dialect.
static bool g_nip44_oversize_rx = false;
inline String nip44_decrypt_ck(const uint8_t ck[32],const char *cb64){
    size_t md=((strlen(cb64)/4)+1)*3;
    uint8_t *blob=(uint8_t*)malloc(md); if (!blob) return "";
    size_t bl=b64_dec(String(cb64),blob,md);
    if (bl<99||blob[0]!=0x02){Serial.printf("NIP-44: bad blob len=%d\n",(int)bl);free(blob);return"";}
    uint8_t *nonce=blob+1, *ct=blob+33;
    size_t cl=bl-33-32; uint8_t *mr=blob+bl-32;
    uint8_t keys[76]; hkdf_expand(ck,32,nonce,32,keys,76);
    uint8_t *ckey=keys, *cnonce=keys+32, *hkey=keys+44;
    uint8_t *mi=(uint8_t*)malloc(32+cl); if (!mi){free(blob);return"";}
    memcpy(mi,nonce,32); memcpy(mi+32,ct,cl);
    uint8_t mc[32]; hmac_sha256(hkey,32,mi,32+cl,mc); free(mi);
    // All 32 bytes are always compared (29 Dec 2026): memcmp stops at the first
    // difference, so its time tells how much of a made-up MAC was right.
    uint8_t md8=0; for (int i=0;i<32;i++) md8|=(uint8_t)(mc[i]^mr[i]);
    memset(mc,0,32);
    if (md8){Serial.println("NIP-44: MAC FAILED");free(blob);return"";}
    uint8_t *plain=(uint8_t*)malloc(cl+1); if (!plain){free(blob);return"";}
    cc20_xor(ckey,cnonce,0,ct,plain,cl); free(blob);
    uint16_t ml=((uint16_t)plain[0]<<8)|plain[1];
    size_t L=ml; g_nip44_oversize_rx=false;
    if (cl-2>65535) {
        // Beyond the spec maximum: the sender wrote (len mod 65536). The spec
        // padding is a function of the real length, so exactly one candidate
        // len = ml + 65536*k reproduces this ciphertext size. Take it.
        for (size_t cand=(size_t)ml+65536; cand<=cl-2; cand+=65536) {
            if (nip44_padded_spec(cand)==cl) { L=cand; g_nip44_oversize_rx=true; break; }
        }
        if (!g_nip44_oversize_rx && ml==0 && cl>6) {
            // Nostrich dialect: 6-byte big-endian length prefix (00 00 LL LL LL LL),
            // then spec chunk padding. Exact-size check before trusting it.
            size_t L6=((size_t)plain[2]<<24)|((size_t)plain[3]<<16)|((size_t)plain[4]<<8)|plain[5];
            if (L6>0 && L6<=cl-6 && nip44_padded_spec(L6)-2+6==cl) {
                g_nip44_oversize_rx=true;
                plain[6+L6]=0; String res=(char*)(plain+6); free(plain);
                Serial.printf("NIP-44: oversize payload cl=%u, 6-byte prefix -> len %u\n",(unsigned)cl,(unsigned)L6);
                return res;
            }
        }
        if (!g_nip44_oversize_rx) {
            // The prefix does not describe this ciphertext (seen: prefix=0,
            // cl=98310 from Nostrich). The MAC has already proven the bytes
            // authentic and every NIP-46 payload is a JSON object, so take the
            // outermost {...} span wherever the sender's library put it.
            Serial.printf("NIP-44: oversize payload cl=%u prefix=%u, head %02x%02x%02x%02x%02x%02x%02x%02x - scanning for JSON\n",
                          (unsigned)cl,(unsigned)ml,plain[0],plain[1],plain[2],plain[3],plain[4],plain[5],plain[6],plain[7]);
            size_t a=0; while (a<cl && plain[a]!='{') a++;
            size_t b=cl; while (b>a && plain[b-1]!='}') b--;
            if (a<cl && b>a) {
                g_nip44_oversize_rx=true;
                plain[b]=0; String res=(char*)(plain+a); free(plain);
                Serial.printf("NIP-44: oversize recovered by scan: json at %u..%u (%u bytes)\n",(unsigned)a,(unsigned)b,(unsigned)(b-a));
                return res;
            }
        } else {
            Serial.printf("NIP-44: oversize payload cl=%u prefix=%u -> len %u (recovered)\n",(unsigned)cl,(unsigned)ml,(unsigned)L);
        }
    }
    if (L>cl-2){Serial.printf("NIP-44: bad len %u\n",(unsigned)L);free(plain);return"";}
    plain[2+L]=0; String res=(char*)(plain+2); free(plain); return res;
}
inline String nip44_decrypt(const uint8_t *op,const uint8_t *tp,const char *cb64){
    // As before, no ECDH for a payload that cannot be a NIP-44 v2 blob (at
    // least 99 bytes, version 0x02: base64 of 132+ characters starting 'A').
    if (!cb64 || strlen(cb64) < 132 || cb64[0] != 'A') { Serial.printf("NIP-44: bad blob len=%d\n", cb64 ? (int)(strlen(cb64)*3/4) : 0); return ""; }
    uint8_t ck[32]; if (!nip44_conv_key(op,tp,ck)) return "";
    String r = nip44_decrypt_ck(ck, cb64); memset(ck, 0, 32); return r;
}
inline String nip44_encrypt(const uint8_t *op,const uint8_t *tp,const char *pt,const uint8_t *n32){
    uint8_t ck[32]; if (!nip44_conv_key(op,tp,ck)) return "";
    uint8_t keys[76]; hkdf_expand(ck,32,n32,32,keys,76);
    uint8_t *ckey=keys, *cnonce=keys+32, *hkey=keys+44;
    size_t plen=strlen(pt), padded=nip44_padded(plen);
    uint8_t *pad=(uint8_t*)calloc(padded,1); if (!pad) return "";
    pad[0]=(uint8_t)(plen>>8); pad[1]=(uint8_t)plen; memcpy(pad+2,pt,plen);
    uint8_t *cipher=(uint8_t*)malloc(padded); if (!cipher){free(pad);return"";}
    cc20_xor(ckey,cnonce,0,pad,cipher,padded); free(pad);
    uint8_t *mi=(uint8_t*)malloc(32+padded); if (!mi){free(cipher);return"";}
    memcpy(mi,n32,32); memcpy(mi+32,cipher,padded);
    uint8_t mac[32]; hmac_sha256(hkey,32,mi,32+padded,mac); free(mi);
    size_t total=1+32+padded+32;
    uint8_t *blob=(uint8_t*)malloc(total); if (!blob){free(cipher);return"";}
    blob[0]=0x02; memcpy(blob+1,n32,32); memcpy(blob+33,cipher,padded);
    memcpy(blob+33+padded,mac,32); free(cipher);
    String res=b64_enc(blob,total); free(blob); return res;
}

// nip44_encrypt_bunker: spec-compliant NIP-44 v2 for interop with standard clients.
// Uses nip44_padded_spec (+2 for length prefix) instead of nip44_padded.
// Use this for NIP-46 bunker responses. Use nip44_encrypt/nip_encrypt for PWA.
inline String nip44_encrypt_bunker_ck(const uint8_t ck[32],const char *pt,const uint8_t *n32){
    uint8_t keys[76]; hkdf_expand(ck,32,n32,32,keys,76);
    uint8_t *ckey=keys, *cnonce=keys+32, *hkey=keys+44;
    size_t plen=strlen(pt), padded=nip44_padded_spec(plen);
    // Over the NIP-44 maximum (65535): mirror the dialect observed from
    // Nostrich on 7 Oct 2026 — a 6-byte big-endian length prefix, then the
    // spec chunk padding. (Its 98310-byte request decoded as 00 00 00 01 4f f8
    // = 86008, data, zeros to a 16384 boundary.) Only reached when the caller
    // has decided to answer an oversize request in kind.
    size_t hdr = (plen > 65535) ? 6 : 2;
    if (hdr == 6) padded = nip44_padded_spec(plen) - 2 + 6;
    uint8_t *pad=(uint8_t*)calloc(padded,1); if (!pad) return "";
    if (hdr == 6) { pad[0]=0; pad[1]=0; pad[2]=(uint8_t)(plen>>24); pad[3]=(uint8_t)(plen>>16); pad[4]=(uint8_t)(plen>>8); pad[5]=(uint8_t)plen; }
    else          { pad[0]=(uint8_t)(plen>>8); pad[1]=(uint8_t)plen; }
    memcpy(pad+hdr,pt,plen);
    uint8_t *cipher=(uint8_t*)malloc(padded); if (!cipher){free(pad);return"";}
    cc20_xor(ckey,cnonce,0,pad,cipher,padded); free(pad);
    uint8_t *mi=(uint8_t*)malloc(32+padded); if (!mi){free(cipher);return"";}
    memcpy(mi,n32,32); memcpy(mi+32,cipher,padded);
    uint8_t mac[32]; hmac_sha256(hkey,32,mi,32+padded,mac); free(mi);
    size_t total=1+32+padded+32;
    uint8_t *blob=(uint8_t*)malloc(total); if (!blob){free(cipher);return"";}
    blob[0]=0x02; memcpy(blob+1,n32,32); memcpy(blob+33,cipher,padded);
    memcpy(blob+33+padded,mac,32); free(cipher);
    String res=b64_enc(blob,total); free(blob); return res;
}
inline String nip44_encrypt_bunker(const uint8_t *op,const uint8_t *tp,const char *pt,const uint8_t *n32){
    uint8_t ck[32]; if (!nip44_conv_key(op,tp,ck)) return "";
    String r = nip44_encrypt_bunker_ck(ck, pt, n32); memset(ck, 0, 32); return r;
}

inline String nip_decrypt(const uint8_t *op,const uint8_t *tp,const char *content){
    if (strstr(content,"?iv=")) return nip04_decrypt_raw(op,tp,content);
    return nip44_decrypt(op,tp,content);
}
inline String nip_encrypt(const uint8_t *op,const uint8_t *tp,const char *pt,const uint8_t *iv){
    return nip44_encrypt(op,tp,pt,iv);
}

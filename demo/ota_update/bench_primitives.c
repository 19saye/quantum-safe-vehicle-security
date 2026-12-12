/*
 * bench_primitives.c -- isolated per-primitive timing for the OTA prototype (WP4).
 *
 * Measures each cryptographic operation used by ota_demo.c in isolation:
 * HQC-128 KeyGen/Encaps/Decaps (PQClean), ML-DSA-44 KeyGen/Sign/Verify
 * (PQClean), HKDF-SHA-256, SHA-256 and AES-256-GCM (OpenSSL).
 * No sockets, files or process start-up are included in the timed region.
 *
 * Output: one CSV row per operation with median, 5th and 95th percentile (us).
 * Usage:  ./bench_primitives [iterations] > primitive_timing.csv
 */
#define _POSIX_C_SOURCE 199309L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "../../vendor/pqclean/crypto_kem/hqc-128/clean/api.h"
#include "../../vendor/pqclean/crypto_sign/ml-dsa-44/clean/api.h"

#define SIGNED_LEN (112u + PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES + 12u + 64u + 16u)
#define BIG_FW (1024u * 1024u)

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void report(const char *name, double *t, int n) {
    qsort(t, (size_t)n, sizeof *t, cmp_double);
    double mean = 0;
    for (int i = 0; i < n; i++) mean += t[i];
    mean /= n;
    printf("%s,%d,%.2f,%.2f,%.2f,%.2f\n", name, n, t[n / 2], t[n * 5 / 100],
           t[n * 95 / 100], mean);
}

static int hkdf(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                const uint8_t *info, size_t info_len, uint8_t out[32]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t len = 32;
    int ok = ctx && EVP_PKEY_derive_init(ctx) > 0 &&
             EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
             EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, (int)salt_len) > 0 &&
             EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, (int)ikm_len) > 0 &&
             EVP_PKEY_CTX_add1_hkdf_info(ctx, info, (int)info_len) > 0 &&
             EVP_PKEY_derive(ctx, out, &len) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int gcm(int enc, const uint8_t key[32], const uint8_t iv[12], const uint8_t *aad,
               size_t aad_len, const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l, ok = c != NULL;
    ok = ok && EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv, enc) == 1;
    ok = ok && EVP_CipherUpdate(c, NULL, &l, aad, (int)aad_len) == 1;
    ok = ok && EVP_CipherUpdate(c, out, &l, in, (int)len) == 1;
    if (!enc) ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    ok = ok && EVP_CipherFinal_ex(c, out + l, &l) == 1;
    if (enc) ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1000;
    if (n < 20) n = 20;
    double *t = malloc(sizeof(double) * (size_t)n);
    static uint8_t pk[PQCLEAN_HQC128_CLEAN_CRYPTO_PUBLICKEYBYTES], sk[PQCLEAN_HQC128_CLEAN_CRYPTO_SECRETKEYBYTES];
    static uint8_t ct[PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES];
    static uint8_t ss[PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES], ss2[PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES];
    static uint8_t spk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES], ssk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES];
    static uint8_t sig[PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES], msg[SIGNED_LEN];
    static uint8_t key[32], iv[12], tag[16], manifest[112], nonce[32], fw[64], out[64];
    static uint8_t big_in[BIG_FW], big_out[BIG_FW], digest[32];
    static const char label[] = "vehicle-ota-hqc128-mldsa44-v1";
    uint8_t info[sizeof label - 1 + 112];
    size_t siglen;
    if (!t) return 1;

    RAND_bytes(msg, sizeof msg); RAND_bytes(manifest, sizeof manifest);
    RAND_bytes(nonce, sizeof nonce); RAND_bytes(fw, sizeof fw); RAND_bytes(iv, sizeof iv);
    RAND_bytes(big_in, sizeof big_in);
    memcpy(info, label, sizeof label - 1); memcpy(info + sizeof label - 1, manifest, 112);

    printf("operation,iterations,median_us,p5_us,p95_us,mean_us\n");
#define TIME(NAME, BODY) do { for (int w = 0; w < 10; w++) { BODY; } \
    for (int i = 0; i < n; i++) { double a = now_us(); BODY; t[i] = now_us() - a; } \
    report(NAME, t, n); } while (0)

    TIME("HQC-128 KeyGen", PQCLEAN_HQC128_CLEAN_crypto_kem_keypair(pk, sk));
    TIME("HQC-128 Encaps", PQCLEAN_HQC128_CLEAN_crypto_kem_enc(ct, ss, pk));
    TIME("HQC-128 Decaps", PQCLEAN_HQC128_CLEAN_crypto_kem_dec(ss2, ct, sk));
    if (memcmp(ss, ss2, sizeof ss) != 0) { fprintf(stderr, "HQC mismatch\n"); return 1; }
    TIME("ML-DSA-44 KeyGen", PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(spk, ssk));
    TIME("ML-DSA-44 Sign", PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(sig, &siglen, msg, sizeof msg, ssk));
    TIME("ML-DSA-44 Verify", if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(sig, siglen, msg, sizeof msg, spk) != 0) return 1);
    TIME("HKDF-SHA-256 (32 B key)", hkdf(ss, sizeof ss, nonce, sizeof nonce, info, sizeof info, key));
    TIME("SHA-256 (64 B firmware)", SHA256(fw, sizeof fw, digest));
    TIME("AES-256-GCM encrypt (64 B)", gcm(1, key, iv, manifest, 112, fw, 64, out, tag));
    TIME("AES-256-GCM decrypt (64 B)", if (gcm(0, key, iv, manifest, 112, out, 64, fw, tag) != 0) return 1);
    int nb = n / 10 < 20 ? 20 : n / 10;
    int saved = n; n = nb;
    TIME("SHA-256 (1 MiB firmware)", SHA256(big_in, BIG_FW, digest));
    TIME("AES-256-GCM encrypt (1 MiB)", gcm(1, key, iv, manifest, 112, big_in, BIG_FW, big_out, tag));
    n = saved;
    free(t);
    return 0;
}

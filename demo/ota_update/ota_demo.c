#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "../../vendor/pqclean/crypto_kem/hqc-128/clean/api.h"
#include "../../vendor/pqclean/crypto_sign/ml-dsa-44/clean/api.h"

#define STATE_DIR "demo/ota_update/state"
#define MANIFEST_LEN 112u
#define NONCE_LEN 32u
#define IV_LEN 12u
#define TAG_LEN 16u
#define FW_LEN 64u
#define SIGNED_LEN (MANIFEST_LEN + PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES + IV_LEN + FW_LEN + TAG_LEN)
#define STATE_LEN 40u
#define REQUEST_WIRE_LEN (16u + 16u + 4u + NONCE_LEN + PQCLEAN_HQC128_CLEAN_CRYPTO_PUBLICKEYBYTES)
#define PACKAGE_WIRE_LEN (MANIFEST_LEN + PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES + IV_LEN + FW_LEN + TAG_LEN + 2u + PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES)
#define TRANSPORT_CHUNK_LEN 64u
#define TRANSPORT_HEADER_LEN 6u

typedef struct {
    uint8_t ecu_id[16];
    uint8_t model_id[16];
    uint32_t current_version;
    uint8_t nonce[NONCE_LEN];
    uint8_t kem_pk[PQCLEAN_HQC128_CLEAN_CRYPTO_PUBLICKEYBYTES];
} ota_request_t;

typedef struct {
    uint8_t manifest[MANIFEST_LEN];
    uint8_t kem_ct[PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES];
    uint8_t iv[IV_LEN];
    uint8_t ciphertext[FW_LEN];
    uint8_t tag[TAG_LEN];
    uint8_t signature[PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES];
    size_t signature_len;
} ota_package_t;

typedef struct {
    uint8_t ecu_id[16];
    uint8_t model_id[16];
    uint32_t current_version;
} ecu_state_t;

static void put_u32(uint8_t *p, uint32_t x) {
    p[0] = (uint8_t)(x >> 24); p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8); p[3] = (uint8_t)x;
}

static uint32_t get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    while (len) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        buf += (size_t)n; len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, uint8_t *buf, size_t len) {
    while (len) {
        ssize_t n = read(fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        buf += (size_t)n; len -= (size_t)n;
    }
    return 0;
}

/* Application-level chunking for the local-socket prototype. This is not ISO-TP. */
static int send_framed(int fd, const uint8_t *buf, size_t len) {
    uint8_t header[TRANSPORT_HEADER_LEN];
    uint32_t sequence = 0;
    size_t offset = 0;
    while (offset < len) {
        size_t chunk = len - offset;
        if (chunk > TRANSPORT_CHUNK_LEN) chunk = TRANSPORT_CHUNK_LEN;
        put_u32(header, sequence++);
        header[4] = (uint8_t)(chunk >> 8);
        header[5] = (uint8_t)chunk;
        if (send_all(fd, header, sizeof header) != 0 ||
            send_all(fd, buf + offset, chunk) != 0) return -1;
        offset += chunk;
    }
    return 0;
}

static int recv_framed(int fd, uint8_t *buf, size_t len) {
    uint8_t header[TRANSPORT_HEADER_LEN];
    uint32_t expected_sequence = 0;
    size_t offset = 0;
    while (offset < len) {
        size_t expected_chunk = len - offset;
        if (expected_chunk > TRANSPORT_CHUNK_LEN) expected_chunk = TRANSPORT_CHUNK_LEN;
        if (recv_all(fd, header, sizeof header) != 0 ||
            get_u32(header) != expected_sequence++) return -1;
        size_t chunk = ((size_t)header[4] << 8) | header[5];
        if (chunk != expected_chunk) return -1;
        if (recv_all(fd, buf + offset, chunk) != 0) return -1;
        offset += chunk;
    }
    return 0;
}

static void encode_request(const ota_request_t *r, uint8_t *out) {
    size_t n = 0;
    memcpy(out + n, r->ecu_id, 16); n += 16;
    memcpy(out + n, r->model_id, 16); n += 16;
    put_u32(out + n, r->current_version); n += 4;
    memcpy(out + n, r->nonce, NONCE_LEN); n += NONCE_LEN;
    memcpy(out + n, r->kem_pk, sizeof r->kem_pk);
}

static void decode_request(const uint8_t *in, ota_request_t *r) {
    size_t n = 0;
    memcpy(r->ecu_id, in + n, 16); n += 16;
    memcpy(r->model_id, in + n, 16); n += 16;
    r->current_version = get_u32(in + n); n += 4;
    memcpy(r->nonce, in + n, NONCE_LEN); n += NONCE_LEN;
    memcpy(r->kem_pk, in + n, sizeof r->kem_pk);
}

static void encode_package(const ota_package_t *p, uint8_t *out) {
    size_t n = 0;
    memcpy(out + n, p->manifest, MANIFEST_LEN); n += MANIFEST_LEN;
    memcpy(out + n, p->kem_ct, sizeof p->kem_ct); n += sizeof p->kem_ct;
    memcpy(out + n, p->iv, IV_LEN); n += IV_LEN;
    memcpy(out + n, p->ciphertext, FW_LEN); n += FW_LEN;
    memcpy(out + n, p->tag, TAG_LEN); n += TAG_LEN;
    out[n++] = (uint8_t)(p->signature_len >> 8); out[n++] = (uint8_t)p->signature_len;
    memcpy(out + n, p->signature, sizeof p->signature);
}

static int decode_package(const uint8_t *in, ota_package_t *p) {
    size_t n = 0;
    memset(p, 0, sizeof *p);
    memcpy(p->manifest, in + n, MANIFEST_LEN); n += MANIFEST_LEN;
    memcpy(p->kem_ct, in + n, sizeof p->kem_ct); n += sizeof p->kem_ct;
    memcpy(p->iv, in + n, IV_LEN); n += IV_LEN;
    memcpy(p->ciphertext, in + n, FW_LEN); n += FW_LEN;
    memcpy(p->tag, in + n, TAG_LEN); n += TAG_LEN;
    p->signature_len = ((size_t)in[n] << 8) | in[n + 1]; n += 2;
    if (p->signature_len != sizeof p->signature) return -1;
    memcpy(p->signature, in + n, sizeof p->signature);
    return 0;
}

static int write_atomic(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    char tmp[256];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) return -1;
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    int ok = fwrite(data, 1, len, f) == len;
    if (fflush(f) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) { remove(tmp); return -1; }
    if (chmod(tmp, mode) != 0 || rename(tmp, path) != 0) { remove(tmp); return -1; }
    return 0;
}

static int read_exact(const char *path, uint8_t *out, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT ? 1 : -1;
    int ok = fread(out, 1, len, f) == len && fgetc(f) == EOF && !ferror(f);
    fclose(f);
    return ok ? 0 : -1;
}

static int save_state(const ecu_state_t *s) {
    uint8_t b[STATE_LEN] = { 'E','C','U','1' };
    memcpy(b + 4, s->ecu_id, 16); memcpy(b + 20, s->model_id, 16);
    put_u32(b + 36, s->current_version);
    return write_atomic(STATE_DIR "/ecu_state.bin", b, sizeof b, 0600);
}

static int load_state(ecu_state_t *s) {
    uint8_t b[STATE_LEN];
    int rc = read_exact(STATE_DIR "/ecu_state.bin", b, sizeof b);
    if (rc == 1) {
        memset(s, 0, sizeof *s);
        memcpy(s->ecu_id, "ECU-001", 7); memcpy(s->model_id, "MODEL-X1", 8);
        s->current_version = 1;
        return save_state(s);
    }
    if (rc != 0 || memcmp(b, "ECU1", 4) != 0) return -1;
    memcpy(s->ecu_id, b + 4, 16); memcpy(s->model_id, b + 20, 16);
    s->current_version = get_u32(b + 36);
    return 0;
}

/* First launch models factory provisioning. The file is a demo trust anchor,
 * not hardware-protected storage. Subsequent launches refuse silent re-keying. */
static int load_or_provision_signing_keys(
    uint8_t *pk, uint8_t *sk, uint8_t *anchor) {
    const char *pk_path = STATE_DIR "/oem_mldsa44_pk.bin";
    const char *sk_path = STATE_DIR "/oem_mldsa44_sk.bin";
    const char *anchor_path = STATE_DIR "/ecu_trust_anchor.bin";
    int p = read_exact(pk_path, pk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
    int s = read_exact(sk_path, sk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES);
    if (p == 1 && s == 1) {
        uint8_t existing_anchor[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
        if (read_exact(anchor_path, existing_anchor, sizeof existing_anchor) == 0) {
            OPENSSL_cleanse(existing_anchor, sizeof existing_anchor);
            return -1; /* do not silently replace a key under an existing anchor */
        }
        if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk) != 0 ||
            write_atomic(pk_path, pk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES, 0600) != 0 ||
            write_atomic(sk_path, sk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES, 0600) != 0)
            return -1;
    } else if (p != 0 || s != 0) return -1;

    int a = read_exact(anchor_path, anchor, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
    if (a == 1) {
        memcpy(anchor, pk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
        if (write_atomic(anchor_path, anchor, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES, 0444) != 0) return -1;
    } else if (a != 0 || CRYPTO_memcmp(anchor, pk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES) != 0) return -1;
    return 0;
}

static int derive_aes_key(const uint8_t *ss, const uint8_t *salt,
                          const uint8_t *manifest, uint8_t *key) {
    static const uint8_t label[] = "vehicle-ota-hqc128-mldsa44-v1";
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t out_len = 32;
    int ok = ctx && EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, NONCE_LEN) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx, ss, PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, label, sizeof label - 1) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx, manifest, MANIFEST_LEN) > 0 &&
        EVP_PKEY_derive(ctx, key, &out_len) > 0 && out_len == 32;
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int gcm_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *aad,
                       const uint8_t *plain, uint8_t *cipher, uint8_t *tag) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(); int n = 0, total = 0, ok = 0;
    if (!ctx) return -1;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(ctx, NULL, &n, aad, MANIFEST_LEN) != 1 ||
        EVP_EncryptUpdate(ctx, cipher, &n, plain, FW_LEN) != 1) goto done;
    total = n;
    if (EVP_EncryptFinal_ex(ctx, cipher + total, &n) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) goto done;
    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx); return ok ? 0 : -1;
}

static int gcm_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *aad,
                       const uint8_t *cipher, const uint8_t *tag, uint8_t *plain) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(); int n = 0, total = 0, ok = 0;
    if (!ctx) return -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1 ||
        EVP_DecryptUpdate(ctx, NULL, &n, aad, MANIFEST_LEN) != 1 ||
        EVP_DecryptUpdate(ctx, plain, &n, cipher, FW_LEN) != 1) goto done;
    total = n;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1 ||
        EVP_DecryptFinal_ex(ctx, plain + total, &n) != 1) goto done;
    ok = 1;
done:
    if (!ok) OPENSSL_cleanse(plain, FW_LEN);
    EVP_CIPHER_CTX_free(ctx); return ok ? 0 : -1;
}

static size_t signed_bytes(const ota_package_t *p, uint8_t *out) {
    size_t n = 0;
    memcpy(out + n, p->manifest, MANIFEST_LEN); n += MANIFEST_LEN;
    memcpy(out + n, p->kem_ct, sizeof p->kem_ct); n += sizeof p->kem_ct;
    memcpy(out + n, p->iv, IV_LEN); n += IV_LEN;
    memcpy(out + n, p->ciphertext, FW_LEN); n += FW_LEN;
    memcpy(out + n, p->tag, TAG_LEN); n += TAG_LEN;
    return n;
}

static int server_make_package(const ota_request_t *r, const uint8_t *sign_sk,
                               ota_package_t *p) {
    uint8_t ss[PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES], key[32], fw[FW_LEN], digest[SHA256_DIGEST_LENGTH];
    uint8_t to_sign[SIGNED_LEN]; int rc = -1;
    if (r->current_version == UINT32_MAX) goto done;
    memset(p, 0, sizeof *p);
    memcpy(p->manifest, "OTA1", 4); memcpy(p->manifest + 4, r->ecu_id, 16);
    memcpy(p->manifest + 20, r->model_id, 16);
    put_u32(p->manifest + 36, r->current_version);
    put_u32(p->manifest + 40, r->current_version + 1);
    memcpy(p->manifest + 44, r->nonce, NONCE_LEN); put_u32(p->manifest + 76, FW_LEN);
    for (size_t i = 0; i < FW_LEN; i++) fw[i] = (uint8_t)(i ^ 0x5a); /* demo firmware */
    if (!SHA256(fw, sizeof fw, digest)) goto done;
    memcpy(p->manifest + 80, digest, sizeof digest);
    if (PQCLEAN_HQC128_CLEAN_crypto_kem_enc(p->kem_ct, ss, r->kem_pk) != 0 ||
        derive_aes_key(ss, r->nonce, p->manifest, key) != 0 ||
        RAND_bytes(p->iv, IV_LEN) != 1 ||
        gcm_encrypt(key, p->iv, p->manifest, fw, p->ciphertext, p->tag) != 0) goto done;
    size_t n = signed_bytes(p, to_sign);
    if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(p->signature, &p->signature_len,
                                                     to_sign, n, sign_sk) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(ss, sizeof ss); OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(fw, sizeof fw); OPENSSL_cleanse(digest, sizeof digest);
    OPENSSL_cleanse(to_sign, sizeof to_sign); return rc;
}

/* Local socket transport keeps request and response serialization explicit.
 * The demo does not open a network listener or contact a remote server. */
static int server_handle_request(int fd, const uint8_t *sign_sk) {
    uint8_t request_wire[REQUEST_WIRE_LEN], package_wire[PACKAGE_WIRE_LEN];
    ota_request_t request; ota_package_t package; int rc = -1;
    memset(&request, 0, sizeof request); memset(&package, 0, sizeof package);
    if (recv_framed(fd, request_wire, sizeof request_wire) != 0) goto done;
    decode_request(request_wire, &request);
    if (server_make_package(&request, sign_sk, &package) != 0) goto done;
    encode_package(&package, package_wire);
    if (send_framed(fd, package_wire, sizeof package_wire) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(request_wire, sizeof request_wire);
    OPENSSL_cleanse(package_wire, sizeof package_wire);
    OPENSSL_cleanse(&request, sizeof request); OPENSSL_cleanse(&package, sizeof package);
    return rc;
}

static int ecu_verify_install(const ota_request_t *r, const ota_package_t *p,
                              const uint8_t *anchor, const uint8_t *kem_sk,
                              ecu_state_t *state) {
    uint8_t ss[PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES], key[32], fw[FW_LEN];
    uint8_t digest[SHA256_DIGEST_LENGTH], to_sign[SIGNED_LEN]; int rc = -1;
    size_t n = signed_bytes(p, to_sign);
    printf("[ECU] 1/4 Verify package signature...\n");
    if (p->signature_len > sizeof p->signature ||
        PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(p->signature, p->signature_len,
                                                 to_sign, n, anchor) != 0) {
        puts("[ECU] REJECT: signature invalid; session aborted."); goto done;
    }
    puts("[ECU] Signature valid.");
    printf("[ECU] 2/4 Verify ECU, model, request nonce and version...\n");
    const uint8_t *m = p->manifest;
    if (memcmp(m, "OTA1", 4) || memcmp(m + 4, r->ecu_id, 16) ||
        memcmp(m + 20, r->model_id, 16) || get_u32(m + 36) != state->current_version ||
        r->current_version != state->current_version ||
        memcmp(m + 44, r->nonce, NONCE_LEN) || get_u32(m + 40) <= state->current_version ||
        get_u32(m + 76) != FW_LEN) {
        puts("[ECU] REJECT: manifest context/rollback check failed; session aborted."); goto done;
    }
    puts("[ECU] Context and monotonic version valid.");
    printf("[ECU] 3/4 HQC-128 decapsulation and HKDF-SHA-256...\n");
    if (PQCLEAN_HQC128_CLEAN_crypto_kem_dec(ss, p->kem_ct, kem_sk) != 0) {
        puts("[ECU] REJECT: decapsulation failed; session aborted."); goto done;
    }
    if (derive_aes_key(ss, r->nonce, p->manifest, key) != 0) goto done;
    printf("[ECU] 4/4 AES-GCM/AAD and firmware SHA-256...\n");
    if (gcm_decrypt(key, p->iv, p->manifest, p->ciphertext, p->tag, fw) != 0 ||
        !SHA256(fw, sizeof fw, digest) || CRYPTO_memcmp(digest, m + 80, sizeof digest) != 0) {
        puts("[ECU] REJECT: authenticated decryption/hash failed; session aborted."); goto done;
    }
    if (write_atomic(STATE_DIR "/installed_firmware.bin", fw, sizeof fw, 0600) != 0) goto done;
    state->current_version = get_u32(m + 40);
    if (save_state(state) != 0) goto done;
    printf("[ECU] ACCEPT: firmware installed; current version is %u.\n", state->current_version);
    rc = 0;
done:
    if (rc != 0) puts("[ECU] Temporary session secrets cleared.");
    OPENSSL_cleanse(ss, sizeof ss); OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(fw, sizeof fw); OPENSSL_cleanse(digest, sizeof digest);
    OPENSSL_cleanse(to_sign, sizeof to_sign); return rc;
}

#ifndef OTA_PROTOCOL_TEST_BUILD
int main(void) {
    uint8_t sign_pk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
    uint8_t sign_sk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES];
    uint8_t anchor[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
    uint8_t kem_sk[PQCLEAN_HQC128_CLEAN_CRYPTO_SECRETKEYBYTES];
    ota_request_t request; ota_package_t package; ecu_state_t state; int rc = 1;
    int sockets[2] = { -1, -1 };
    uint8_t request_wire[REQUEST_WIRE_LEN], package_wire[PACKAGE_WIRE_LEN];
    memset(&request, 0, sizeof request); memset(&package, 0, sizeof package);
    memset(request_wire, 0, sizeof request_wire); memset(package_wire, 0, sizeof package_wire);
    if (mkdir(STATE_DIR, 0700) != 0 && errno != EEXIST) { perror("state directory"); return 1; }
    if (load_or_provision_signing_keys(sign_pk, sign_sk, anchor) != 0 || load_state(&state) != 0) {
        fputs("Provisioning/state error. Check demo/ota_update/state.\n", stderr); goto done;
    }
    memset(&request, 0, sizeof request);
    memcpy(request.ecu_id, state.ecu_id, sizeof request.ecu_id);
    memcpy(request.model_id, state.model_id, sizeof request.model_id);
    request.current_version = state.current_version;
    if (RAND_bytes(request.nonce, NONCE_LEN) != 1 ||
        PQCLEAN_HQC128_CLEAN_crypto_kem_keypair(request.kem_pk, kem_sk) != 0) goto done;
    printf("[ECU] Request: id=%.7s model=%.8s version=%u, fresh nonce and ephemeral HQC key sent.\n",
           request.ecu_id, request.model_id, request.current_version);
    if (server_make_package(&request, sign_sk, &package) != 0) {
        fputs("[SERVER] Package creation failed.\n", stderr); goto done;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) { perror("socketpair"); goto done; }
    encode_request(&request, request_wire);
    if (send_framed(sockets[0], request_wire, sizeof request_wire) != 0 ||
        server_handle_request(sockets[1], sign_sk) != 0 ||
        recv_framed(sockets[0], package_wire, sizeof package_wire) != 0 ||
        decode_package(package_wire, &package) != 0) {
        fputs("[SERVER/ECU] Local transport failed.\n", stderr); goto done;
    }
    puts("[SERVER] Request received; signed package returned over local socket.");
    if (ecu_verify_install(&request, &package, anchor, kem_sk, &state) == 0) rc = 0;
done:
    if (sockets[0] >= 0) close(sockets[0]);
    if (sockets[1] >= 0) close(sockets[1]);
    OPENSSL_cleanse(sign_sk, sizeof sign_sk); OPENSSL_cleanse(kem_sk, sizeof kem_sk);
    OPENSSL_cleanse(&request, sizeof request); OPENSSL_cleanse(&package, sizeof package);
    OPENSSL_cleanse(request_wire, sizeof request_wire); OPENSSL_cleanse(package_wire, sizeof package_wire);
    return rc;
}
#endif

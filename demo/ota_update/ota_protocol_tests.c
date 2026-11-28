#define OTA_PROTOCOL_TEST_BUILD
#include "ota_demo.c"

typedef int (*package_mutator_t)(ota_request_t *, ota_package_t *);

static uint8_t signing_pk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];
static uint8_t signing_sk[PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES];
static uint8_t trust_anchor[PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES];

static int reset_fixture(ecu_state_t *state, ota_request_t *request,
                         ota_package_t *package, uint8_t *kem_sk) {
    if (load_or_provision_signing_keys(signing_pk, signing_sk, trust_anchor) != 0 ||
        load_state(state) != 0) return -1;
    state->current_version = 1;
    if (save_state(state) != 0) return -1;
    remove(STATE_DIR "/installed_firmware.bin");

    memset(request, 0, sizeof *request);
    memcpy(request->ecu_id, state->ecu_id, sizeof request->ecu_id);
    memcpy(request->model_id, state->model_id, sizeof request->model_id);
    request->current_version = state->current_version;
    if (RAND_bytes(request->nonce, NONCE_LEN) != 1 ||
        PQCLEAN_HQC128_CLEAN_crypto_kem_keypair(request->kem_pk, kem_sk) != 0 ||
        server_make_package(request, signing_sk, package) != 0) return -1;
    return 0;
}

static int resign_package(ota_package_t *package) {
    uint8_t message[SIGNED_LEN];
    size_t message_len = signed_bytes(package, message);
    int rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(
        package->signature, &package->signature_len, message, message_len,
        signing_sk);
    OPENSSL_cleanse(message, sizeof message);
    return rc;
}

static int mutate_wrong_model(ota_request_t *request, ota_package_t *package) {
    (void)request;
    package->manifest[20] ^= 1u;
    return resign_package(package);
}

static int mutate_wrong_target(ota_request_t *request, ota_package_t *package) {
    (void)request;
    package->manifest[4] ^= 1u;
    return resign_package(package);
}

static int mutate_wrong_anchor(ota_request_t *request, ota_package_t *package) {
    (void)request;
    (void)package;
    trust_anchor[0] ^= 1u;
    return 0;
}

static int mutate_replayed_nonce(ota_request_t *request, ota_package_t *package) {
    (void)package;
    request->nonce[0] ^= 1u;
    return 0;
}

static int mutate_rollback_version(ota_request_t *request, ota_package_t *package) {
    (void)request;
    put_u32(package->manifest + 40, 1u);
    return resign_package(package);
}

static int mutate_signature(ota_request_t *request, ota_package_t *package) {
    (void)request;
    package->signature[0] ^= 1u;
    return 0;
}

static int mutate_gcm_tag(ota_request_t *request, ota_package_t *package) {
    (void)request;
    package->tag[0] ^= 1u;
    return resign_package(package);
}

static int mutate_firmware_hash(ota_request_t *request, ota_package_t *package) {
    uint8_t ss[PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES];
    uint8_t key[32], firmware[FW_LEN], message[SIGNED_LEN];
    int rc = -1;
    package->manifest[80] ^= 1u; /* Keep a valid GCM envelope but a wrong signed digest. */
    for (size_t i = 0; i < FW_LEN; i++) firmware[i] = (uint8_t)(i ^ 0x5a);
    if (PQCLEAN_HQC128_CLEAN_crypto_kem_enc(package->kem_ct, ss, request->kem_pk) != 0 ||
        derive_aes_key(ss, request->nonce, package->manifest, key) != 0 ||
        RAND_bytes(package->iv, IV_LEN) != 1 ||
        gcm_encrypt(key, package->iv, package->manifest, firmware,
                    package->ciphertext, package->tag) != 0) goto done;
    size_t message_len = signed_bytes(package, message);
    if (PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(
            package->signature, &package->signature_len, message, message_len,
            signing_sk) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(ss, sizeof ss);
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(firmware, sizeof firmware);
    OPENSSL_cleanse(message, sizeof message);
    return rc;
}

static int run_package_case(const char *name, package_mutator_t mutate,
                            int expect_accept) {
    ecu_state_t state, state_after;
    ota_request_t request;
    ota_package_t package;
    uint8_t kem_sk[PQCLEAN_HQC128_CLEAN_CRYPTO_SECRETKEYBYTES];
    int ok = 0;

    memset(&state, 0, sizeof state);
    memset(&request, 0, sizeof request);
    memset(&package, 0, sizeof package);
    memset(kem_sk, 0, sizeof kem_sk);

    if (reset_fixture(&state, &request, &package, kem_sk) != 0 ||
        (mutate && mutate(&request, &package) != 0)) goto done;

    int rc = ecu_verify_install(&request, &package, trust_anchor, kem_sk, &state);
    int accepted = rc == 0;
    if (accepted != expect_accept || load_state(&state_after) != 0) goto done;

    if (expect_accept) {
        uint8_t installed[FW_LEN];
        if (state_after.current_version != 2 ||
            read_exact(STATE_DIR "/installed_firmware.bin", installed, sizeof installed) != 0) {
            OPENSSL_cleanse(installed, sizeof installed);
            goto done;
        }
        OPENSSL_cleanse(installed, sizeof installed);
    } else if (state_after.current_version != 1 ||
               access(STATE_DIR "/installed_firmware.bin", F_OK) == 0) {
        goto done;
    }

    printf("[PASS] OTA package case: %s\n", name);
    ok = 1;
done:
    if (!ok) fprintf(stderr, "[FAIL] OTA package case: %s\n", name);
    OPENSSL_cleanse(kem_sk, sizeof kem_sk);
    OPENSSL_cleanse(&request, sizeof request);
    OPENSSL_cleanse(&package, sizeof package);
    return ok ? 0 : -1;
}

static int test_signature_length(void) {
    ota_package_t package;
    uint8_t wire[PACKAGE_WIRE_LEN];
    memset(&package, 0, sizeof package);
    memset(wire, 0, sizeof wire);
    encode_package(&package, wire);
    size_t length_offset = MANIFEST_LEN + sizeof package.kem_ct + IV_LEN + FW_LEN + TAG_LEN;
    wire[length_offset] = 0;
    wire[length_offset + 1] = 1;
    int rejected = decode_package(wire, &package) != 0;
    OPENSSL_cleanse(&package, sizeof package);
    OPENSSL_cleanse(wire, sizeof wire);
    if (!rejected) {
        fputs("[FAIL] OTA package case: invalid signature length\n", stderr);
        return -1;
    }
    puts("[PASS] OTA package case: invalid signature length");
    return 0;
}

static int test_fixed_package_serialization(void) {
    ecu_state_t state;
    ota_request_t request;
    ota_package_t package, decoded;
    uint8_t kem_sk[PQCLEAN_HQC128_CLEAN_CRYPTO_SECRETKEYBYTES];
    uint8_t wire[PACKAGE_WIRE_LEN], wire_again[PACKAGE_WIRE_LEN];
    memset(&state, 0, sizeof state);
    memset(&request, 0, sizeof request);
    memset(&package, 0, sizeof package);
    memset(&decoded, 0, sizeof decoded);
    memset(kem_sk, 0, sizeof kem_sk);
    memset(wire, 0, sizeof wire);
    memset(wire_again, 0, sizeof wire_again);

    int ok = reset_fixture(&state, &request, &package, kem_sk) == 0;
    if (ok) {
        encode_package(&package, wire);
        ok = decode_package(wire, &decoded) == 0;
    }
    if (ok) {
        encode_package(&decoded, wire_again);
        ok = CRYPTO_memcmp(wire, wire_again, sizeof wire) == 0;
    }
    OPENSSL_cleanse(kem_sk, sizeof kem_sk);
    OPENSSL_cleanse(&request, sizeof request);
    OPENSSL_cleanse(&package, sizeof package);
    OPENSSL_cleanse(&decoded, sizeof decoded);
    OPENSSL_cleanse(wire, sizeof wire);
    OPENSSL_cleanse(wire_again, sizeof wire_again);
    if (!ok) {
        fputs("[FAIL] OTA package case: fixed-length package serialization\n", stderr);
        return -1;
    }
    printf("[PASS] OTA package case: fixed-length serialization (%u bytes)\n",
           (unsigned)PACKAGE_WIRE_LEN);
    return 0;
}

static int test_framed_round_trip(void) {
    int sockets[2] = { -1, -1 };
    uint8_t sent[257], received[sizeof sent];
    for (size_t i = 0; i < sizeof sent; i++) sent[i] = (uint8_t)(i * 17u);
    int ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0 &&
             send_framed(sockets[0], sent, sizeof sent) == 0 &&
             shutdown(sockets[0], SHUT_WR) == 0 &&
             recv_framed(sockets[1], received, sizeof received) == 0 &&
             CRYPTO_memcmp(sent, received, sizeof sent) == 0;
    if (sockets[0] >= 0) close(sockets[0]);
    if (sockets[1] >= 0) close(sockets[1]);
    if (!ok) {
        fputs("[FAIL] transport case: ordered 64-byte chunk transfer\n", stderr);
        return -1;
    }
    puts("[PASS] transport case: ordered 64-byte chunk transfer");
    return 0;
}

static int test_interrupted_transfer(void) {
    int sockets[2] = { -1, -1 };
    uint8_t header[TRANSPORT_HEADER_LEN] = { 0 };
    uint8_t sent[10] = { 0 }, received[100];
    put_u32(header, 0);
    header[4] = 0;
    header[5] = 64;
    int ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0 &&
             send_all(sockets[0], header, sizeof header) == 0 &&
             send_all(sockets[0], sent, sizeof sent) == 0 &&
             shutdown(sockets[0], SHUT_WR) == 0 &&
             recv_framed(sockets[1], received, sizeof received) != 0;
    if (sockets[0] >= 0) close(sockets[0]);
    if (sockets[1] >= 0) close(sockets[1]);
    if (!ok) {
        fputs("[FAIL] transport case: interrupted transfer abort\n", stderr);
        return -1;
    }
    ecu_state_t state_after_abort;
    if (load_state(&state_after_abort) != 0 || state_after_abort.current_version != 1 ||
        access(STATE_DIR "/installed_firmware.bin", F_OK) == 0) {
        fputs("[FAIL] transport case: interrupted transfer changed installed state\n", stderr);
        return -1;
    }
    puts("[PASS] transport case: interrupted transfer abort");
    puts("[PASS] transport case: abort preserves file-backed version and firmware");
    return 0;
}

static int test_out_of_order_frame(void) {
    int sockets[2] = { -1, -1 };
    uint8_t header[TRANSPORT_HEADER_LEN] = { 0 }, byte = 0, received = 0;
    put_u32(header, 1); /* The first expected sequence number is zero. */
    header[5] = 1;
    int ok = socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0 &&
             send_all(sockets[0], header, sizeof header) == 0 &&
             send_all(sockets[0], &byte, 1) == 0 &&
             recv_framed(sockets[1], &received, 1) != 0;
    if (sockets[0] >= 0) close(sockets[0]);
    if (sockets[1] >= 0) close(sockets[1]);
    if (!ok) {
        fputs("[FAIL] transport case: out-of-order block rejection\n", stderr);
        return -1;
    }
    puts("[PASS] transport case: out-of-order block rejection");
    return 0;
}

static int run_protocol_tests(void) {
    int failures = 0;
    failures += run_package_case("nominal install", NULL, 1) != 0;
    failures += run_package_case("invalid ML-DSA signature", mutate_signature, 0) != 0;
    failures += run_package_case("wrong trust anchor", mutate_wrong_anchor, 0) != 0;
    failures += run_package_case("mismatched ECU identifier", mutate_wrong_target, 0) != 0;
    failures += run_package_case("mismatched model", mutate_wrong_model, 0) != 0;
    failures += run_package_case("replayed request nonce", mutate_replayed_nonce, 0) != 0;
    failures += run_package_case("rollback version", mutate_rollback_version, 0) != 0;
    failures += run_package_case("invalid GCM tag", mutate_gcm_tag, 0) != 0;
    failures += run_package_case("firmware digest mismatch", mutate_firmware_hash, 0) != 0;
    failures += test_signature_length() != 0;
    failures += test_fixed_package_serialization() != 0;
    return failures;
}

static int run_transport_tests(void) {
    int failures = 0;
    failures += test_framed_round_trip() != 0;
    failures += test_interrupted_transfer() != 0;
    failures += test_out_of_order_frame() != 0;
    failures += run_package_case("fresh session after aborted transfer", NULL, 1) != 0;
    return failures;
}

int main(int argc, char **argv) {
    int failures;
    if (argc == 2 && strcmp(argv[1], "--protocol") == 0)
        failures = run_protocol_tests();
    else if (argc == 2 && strcmp(argv[1], "--transport") == 0)
        failures = run_transport_tests();
    else if (argc == 1)
        failures = run_protocol_tests() + run_transport_tests();
    else {
        fprintf(stderr, "Usage: %s [--protocol|--transport]\n", argv[0]);
        return 2;
    }
    if (failures) {
        fprintf(stderr, "%d OTA test(s) failed.\n", failures);
        return 1;
    }
    puts("Selected OTA test suite passed.");
    return 0;
}

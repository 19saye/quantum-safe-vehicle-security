INC_DIR := ../PrscHQC/include
SRC_DIR := ../PrscHQC/src
PQCLEAN_DIR  := vendor/pqclean/crypto_kem/hqc-128/clean
PQCOMMON_DIR := vendor/pqclean/common
MLDSA_DIR    := vendor/pqclean/crypto_sign/ml-dsa-44/clean
OTA_DIR      := demo/ota_update
SUPPORT_DIR := support
DEMO_DIR := demo/failsafe_car
OTA_CRYPTO_SOURCES := \
	$(MLDSA_DIR)/ntt.c \
	$(MLDSA_DIR)/packing.c \
	$(MLDSA_DIR)/poly.c \
	$(MLDSA_DIR)/polyvec.c \
	$(MLDSA_DIR)/reduce.c \
	$(MLDSA_DIR)/rounding.c \
	$(MLDSA_DIR)/sign.c \
	$(MLDSA_DIR)/symmetric-shake.c \
	$(PQCOMMON_DIR)/randombytes.c \
	$(PQCLEAN_DIR)/code.c \
	$(PQCLEAN_DIR)/fft.c \
	$(PQCLEAN_DIR)/gf.c \
	$(PQCLEAN_DIR)/gf2x.c \
	$(PQCLEAN_DIR)/hqc.c \
	$(PQCLEAN_DIR)/kem.c \
	$(PQCLEAN_DIR)/parsing.c \
	$(PQCLEAN_DIR)/vector.c \
	$(PQCLEAN_DIR)/reed_muller.c \
	$(PQCLEAN_DIR)/reed_solomon.c \
	$(PQCLEAN_DIR)/shake_ds.c \
	$(PQCLEAN_DIR)/shake_prng.c \
	$(PQCOMMON_DIR)/fips202.c \
	$(PQCOMMON_DIR)/sp800-185.c

CC := clang
CFLAGS := -O3 -std=c11 -Wall -Wextra -Wno-unused-parameter
OPENSSL_PREFIX := $(shell brew --prefix openssl 2>/dev/null)
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null) $(if $(OPENSSL_PREFIX),-I$(OPENSSL_PREFIX)/include)
OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null) $(if $(OPENSSL_PREFIX),-L$(OPENSSL_PREFIX)/lib) -lcrypto

.PHONY: mock
mock: badpk

badpk: experiments/badpk.c
	$(CC) $(CFLAGS) -I$(INC_DIR) $^ \
		$(SRC_DIR)/channel.c $(SRC_DIR)/crypto.c $(SRC_DIR)/packet.c \
		-o $@

.PHONY: real
real: badpk_real
badpk_real: experiments/badpk_real.c $(SUPPORT_DIR)/randombytes.c
	$(CC) $(CFLAGS) -I$(PQCLEAN_DIR) -I$(PQCOMMON_DIR) -I$(SUPPORT_DIR) $^ \
		$(PQCOMMON_DIR)/randombytes.c \
		$(PQCLEAN_DIR)/code.c \
		$(PQCLEAN_DIR)/fft.c \
		$(PQCLEAN_DIR)/gf.c \
		$(PQCLEAN_DIR)/gf2x.c \
		$(PQCLEAN_DIR)/hqc.c \
		$(PQCLEAN_DIR)/kem.c \
		$(PQCLEAN_DIR)/parsing.c \
		$(PQCLEAN_DIR)/vector.c \
		$(PQCLEAN_DIR)/reed_muller.c \
		$(PQCLEAN_DIR)/reed_solomon.c \
		$(PQCLEAN_DIR)/shake_ds.c \
		$(PQCLEAN_DIR)/shake_prng.c \
		$(PQCOMMON_DIR)/fips202.c \
		$(PQCOMMON_DIR)/sp800-185.c \
		-o $@

.PHONY: demo
demo: $(DEMO_DIR)/failsafe_demo

$(DEMO_DIR)/failsafe_demo: $(DEMO_DIR)/main_demo.c $(DEMO_DIR)/aes_gcm.c $(DEMO_DIR)/packet_format.c $(DEMO_DIR)/failsafe_ecu.c $(SUPPORT_DIR)/randombytes.c
	$(CC) $(CFLAGS) \
		-I$(PQCLEAN_DIR) -I$(PQCOMMON_DIR) -I$(SUPPORT_DIR) -I$(DEMO_DIR) \
		$^ \
		$(PQCOMMON_DIR)/randombytes.c \
		$(PQCLEAN_DIR)/code.c \
		$(PQCLEAN_DIR)/fft.c \
		$(PQCLEAN_DIR)/gf.c \
		$(PQCLEAN_DIR)/gf2x.c \
		$(PQCLEAN_DIR)/hqc.c \
		$(PQCLEAN_DIR)/kem.c \
		$(PQCLEAN_DIR)/parsing.c \
		$(PQCLEAN_DIR)/vector.c \
		$(PQCLEAN_DIR)/reed_muller.c \
		$(PQCLEAN_DIR)/reed_solomon.c \
		$(PQCLEAN_DIR)/shake_ds.c \
		$(PQCLEAN_DIR)/shake_prng.c \
		$(PQCOMMON_DIR)/fips202.c \
		$(PQCOMMON_DIR)/sp800-185.c \
		-lssl -lcrypto \
		-o $@

.PHONY: ota
ota: $(OTA_DIR)/ota_demo

$(OTA_DIR)/ota_demo: $(OTA_DIR)/ota_demo.c
	$(CC) $(CFLAGS) \
		$(OPENSSL_CFLAGS) -I$(MLDSA_DIR) -I$(PQCLEAN_DIR) -I$(PQCOMMON_DIR) -I$(SUPPORT_DIR) \
		$< $(OTA_CRYPTO_SOURCES) \
		$(OPENSSL_LIBS) \
		-o $@

.PHONY: ota-test ota-protocol-test ota-transport-test
ota-test: ota-protocol-test ota-transport-test

ota-protocol-test: $(OTA_DIR)/ota_protocol_tests
	./scripts/run_ota_tests.sh --protocol

ota-transport-test: $(OTA_DIR)/ota_protocol_tests
	./scripts/run_ota_tests.sh --transport

.PHONY: telemetry-generate telemetry-evaluate
telemetry-generate:
	python3 $(DEMO_DIR)/generate_telemetry.py

telemetry-evaluate:
	python3 $(DEMO_DIR)/evaluate_attack_detection.py

$(OTA_DIR)/ota_protocol_tests: $(OTA_DIR)/ota_protocol_tests.c $(OTA_DIR)/ota_demo.c $(OTA_CRYPTO_SOURCES)
	$(CC) $(CFLAGS) \
		$(OPENSSL_CFLAGS) -I$(MLDSA_DIR) -I$(PQCLEAN_DIR) -I$(PQCOMMON_DIR) -I$(SUPPORT_DIR) \
		-Wno-unused-function $< $(OTA_CRYPTO_SOURCES) $(OPENSSL_LIBS) \
		-o $@

.PHONY: clean
clean:
	rm -f badpk badpk_real $(DEMO_DIR)/failsafe_demo $(OTA_DIR)/ota_demo $(OTA_DIR)/ota_protocol_tests

# WP4: isolated per-primitive timing (no sockets, files or process start-up)
.PHONY: ota-bench
ota-bench: $(OTA_DIR)/bench_primitives
	./$(OTA_DIR)/bench_primitives 1000 | tee $(OTA_DIR)/primitive_timing.csv

$(OTA_DIR)/bench_primitives: $(OTA_DIR)/bench_primitives.c $(OTA_CRYPTO_SOURCES)
	$(CC) $(CFLAGS) $(OPENSSL_CFLAGS) -I$(MLDSA_DIR) -I$(PQCLEAN_DIR) -I$(PQCOMMON_DIR) -I$(SUPPORT_DIR) $< $(OTA_CRYPTO_SOURCES) $(OPENSSL_LIBS) -o $@

# WP5 extended analysis: ROC-AUC, PR-AUC, 20 seeds, contamination sweep
.PHONY: telemetry-extended
telemetry-extended:
	python3 analysis/telemetry_extended.py . analysis/results

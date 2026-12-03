#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "psa/crypto.h"

namespace ps4_crypto {

/** Initialize PSA Crypto subsystem (safe to call multiple times). */
bool init();

/**
 * Encrypt 16-byte AES key with Sony's static RSA-2048 public key
 * using RSAES-OAEP with SHA-1. Writes 256 bytes to out_encrypted.
 */
bool rsa_oaep_encrypt_sony_key(const uint8_t key_16[16], uint8_t out_encrypted[256]);

/**
 * Compute 64-char lowercase hex SHA-256 of a decimal PSN Account ID string
 * for use as PS4 Second Screen user-credential.
 */
bool account_id_to_credential(std::string_view decimal_account_id, std::string& out_hex);

/**
 * Maintains continuous AES-128-CBC (no padding) TX and RX stream states
 * across PS4 Second Screen TCP 997 packets.
 */
class AesStreamSession {
public:
    AesStreamSession() = default;
    ~AesStreamSession();

    AesStreamSession(const AesStreamSession&) = delete;
    AesStreamSession& operator=(const AesStreamSession&) = delete;

    /** Set up TX and RX AES-128-CBC streams with the given key and initial IV. */
    bool start(const uint8_t key[16], const uint8_t iv[16]);

    /** Encrypt a 16-byte-aligned plaintext packet in continuous CBC mode. */
    bool encrypt(const uint8_t* plain, size_t len, std::vector<uint8_t>& out_cipher);

    /** Decrypt a 16-byte-aligned ciphertext chunk in continuous CBC mode. */
    bool decrypt(const uint8_t* cipher, size_t len, std::vector<uint8_t>& out_plain);

    /** Release PSA key and cipher operations. */
    void reset();

private:
    bool active_ = false;
    mbedtls_svc_key_id_t key_id_ = MBEDTLS_SVC_KEY_ID_INIT;
    psa_cipher_operation_t tx_op_ = PSA_CIPHER_OPERATION_INIT;
    psa_cipher_operation_t rx_op_ = PSA_CIPHER_OPERATION_INIT;
};

}  // namespace ps4_crypto

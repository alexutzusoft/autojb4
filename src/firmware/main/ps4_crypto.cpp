#include "ps4_crypto.hpp"

#include <cstdio>
#include <cstring>

#include "esp_log.h"
#include "mbedtls/pk.h"

namespace ps4_crypto {
namespace {

constexpr const char* kTag = "ps4_crypto";

constexpr const char kSonyPublicKeyPem[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxfAO/MDk5ovZpp7xlG9J\n"
    "JKc4Sg4ztAz+BbOt6Gbhub02tF9bryklpTIyzM0v817pwQ3TCoigpxEcWdTykhDL\n"
    "cGhAbcp6E7Xh8aHEsqgtQ/c+wY1zIl3fU//uddlB1XuipXthDv6emXsyyU/tJWqc\n"
    "zy9HCJncLJeYo7MJvf2TE9nnlVm1x4flmD0k1zrvb3MONqoZbKb/TQVuVhBv7SM+\n"
    "U5PSi3diXIx1Nnj4vQ8clRNUJ5X1tT9XfVmKQS1J513XNZ0uYHYRDzQYujpLWucu\n"
    "ob7v50wCpUm3iKP1fYCixMP6xFm0jPYz1YQaMV35VkYwc40qgk3av0PDS+1G0dCm\n"
    "swIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

}  // namespace

bool init() {
    const psa_status_t st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        ESP_LOGE(kTag, "psa_crypto_init failed: %d", static_cast<int>(st));
        return false;
    }
    return true;
}

bool rsa_oaep_encrypt_sony_key(const uint8_t key_16[16], uint8_t out_encrypted[256]) {
    if (!init()) {
        return false;
    }

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);

    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t psa_key = MBEDTLS_SVC_KEY_ID_INIT;
    bool ok = false;

    do {
        // PEM length must include trailing NUL for mbedtls_pk_parse_public_key.
        int ret = mbedtls_pk_parse_public_key(
            &pk,
            reinterpret_cast<const unsigned char*>(kSonyPublicKeyPem),
            sizeof(kSonyPublicKeyPem));
        if (ret != 0) {
            ESP_LOGE(kTag, "mbedtls_pk_parse_public_key failed: -0x%04x", -ret);
            break;
        }

        ret = mbedtls_pk_get_psa_attributes(&pk, PSA_KEY_USAGE_ENCRYPT, &attrs);
        if (ret != 0) {
            ESP_LOGE(kTag, "mbedtls_pk_get_psa_attributes failed: -0x%04x", -ret);
            break;
        }
        psa_set_key_algorithm(&attrs, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_1));

        ret = mbedtls_pk_import_into_psa(&pk, &attrs, &psa_key);
        if (ret != 0) {
            ESP_LOGE(kTag, "mbedtls_pk_import_into_psa failed: -0x%04x", -ret);
            break;
        }

        size_t out_len = 0;
        const psa_status_t st = psa_asymmetric_encrypt(
            psa_key,
            PSA_ALG_RSA_OAEP(PSA_ALG_SHA_1),
            key_16,
            16,
            nullptr,
            0,
            out_encrypted,
            256,
            &out_len);
        if (st != PSA_SUCCESS || out_len != 256) {
            ESP_LOGE(kTag, "psa_asymmetric_encrypt failed: %d (len=%u)",
                     static_cast<int>(st), static_cast<unsigned>(out_len));
            break;
        }
        ok = true;
    } while (false);

    if (!mbedtls_svc_key_id_is_null(psa_key)) {
        psa_destroy_key(psa_key);
    }
    psa_reset_key_attributes(&attrs);
    mbedtls_pk_free(&pk);
    return ok;
}

bool account_id_to_credential(std::string_view decimal_account_id, std::string& out_hex) {
    if (decimal_account_id.empty() || !init()) {
        return false;
    }
    uint8_t digest[32]{};
    size_t hash_len = 0;
    const psa_status_t st = psa_hash_compute(
        PSA_ALG_SHA_256,
        reinterpret_cast<const uint8_t*>(decimal_account_id.data()),
        decimal_account_id.size(),
        digest,
        sizeof(digest),
        &hash_len);
    if (st != PSA_SUCCESS || hash_len != sizeof(digest)) {
        return false;
    }

    out_hex.resize(64);
    for (size_t i = 0; i < sizeof(digest); ++i) {
        std::snprintf(&out_hex[i * 2], 3, "%02x", digest[i]);
    }
    return true;
}

AesStreamSession::~AesStreamSession() {
    reset();
}

void AesStreamSession::reset() {
    if (active_) {
        psa_cipher_abort(&tx_op_);
        psa_cipher_abort(&rx_op_);
        active_ = false;
    }
    if (!mbedtls_svc_key_id_is_null(key_id_)) {
        psa_destroy_key(key_id_);
        key_id_ = MBEDTLS_SVC_KEY_ID_INIT;
    }
}

bool AesStreamSession::start(const uint8_t key[16], const uint8_t iv[16]) {
    reset();
    if (!init()) {
        return false;
    }

    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs, 128);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attrs, PSA_ALG_CBC_NO_PADDING);

    psa_status_t st = psa_import_key(&attrs, key, 16, &key_id_);
    psa_reset_key_attributes(&attrs);
    if (st != PSA_SUCCESS) {
        ESP_LOGE(kTag, "psa_import_key(AES) failed: %d", static_cast<int>(st));
        reset();
        return false;
    }

    tx_op_ = PSA_CIPHER_OPERATION_INIT;
    rx_op_ = PSA_CIPHER_OPERATION_INIT;

    st = psa_cipher_encrypt_setup(&tx_op_, key_id_, PSA_ALG_CBC_NO_PADDING);
    if (st == PSA_SUCCESS) {
        st = psa_cipher_set_iv(&tx_op_, iv, 16);
    }
    if (st != PSA_SUCCESS) {
        ESP_LOGE(kTag, "TX cipher setup failed: %d", static_cast<int>(st));
        reset();
        return false;
    }

    st = psa_cipher_decrypt_setup(&rx_op_, key_id_, PSA_ALG_CBC_NO_PADDING);
    if (st == PSA_SUCCESS) {
        st = psa_cipher_set_iv(&rx_op_, iv, 16);
    }
    if (st != PSA_SUCCESS) {
        ESP_LOGE(kTag, "RX cipher setup failed: %d", static_cast<int>(st));
        reset();
        return false;
    }

    active_ = true;
    return true;
}

bool AesStreamSession::encrypt(
    const uint8_t* plain,
    size_t len,
    std::vector<uint8_t>& out_cipher) {
    if (!active_ || len == 0 || (len % 16) != 0) {
        return false;
    }
    out_cipher.resize(len + 16);
    size_t out_len = 0;
    const psa_status_t st = psa_cipher_update(
        &tx_op_, plain, len, out_cipher.data(), out_cipher.size(), &out_len);
    if (st != PSA_SUCCESS || out_len != len) {
        ESP_LOGE(kTag, "psa_cipher_update(enc) failed: %d (out=%u)",
                 static_cast<int>(st), static_cast<unsigned>(out_len));
        return false;
    }
    out_cipher.resize(out_len);
    return true;
}

bool AesStreamSession::decrypt(
    const uint8_t* cipher,
    size_t len,
    std::vector<uint8_t>& out_plain) {
    if (!active_ || len == 0 || (len % 16) != 0) {
        return false;
    }
    out_plain.resize(len + 16);
    size_t out_len = 0;
    const psa_status_t st = psa_cipher_update(
        &rx_op_, cipher, len, out_plain.data(), out_plain.size(), &out_len);
    if (st != PSA_SUCCESS || out_len != len) {
        ESP_LOGE(kTag, "psa_cipher_update(dec) failed: %d (out=%u)",
                 static_cast<int>(st), static_cast<unsigned>(out_len));
        return false;
    }
    out_plain.resize(out_len);
    return true;
}

}  // namespace ps4_crypto

#pragma once
// crypto_utils.h
// Lightweight C++ wrappers around OpenSSL for:
//  - ECC point/scalar operations (prime256v1)
//  - SHA256/HMAC-SHA256
//  - AES-256-CBC + HMAC-SHA256 authenticated encryption (used for Ekis/Dec in registration)
//  - serialization helpers (point <-> bytes, bn <-> bytes)
//  - KDF (SHA512-based split)
//
// The functions are intentionally low-level and commented so they map 1:1
// with the mathematical operations described in the paper's protocol steps.

#include <vector>
#include <string>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/evp.h>

namespace crypto {

struct aes_package {
    std::vector<uint8_t> iv;         // 16 bytes
    std::vector<uint8_t> ciphertext; // variable
    std::vector<uint8_t> hmac;       // 32 bytes
};

// initialize and free helpers for OpenSSL objects
EC_GROUP* create_group();
void free_group(EC_GROUP* g);

BIGNUM* bn_new();
void bn_free(BIGNUM* bn);

// Generate scalar in 1..order-1
BIGNUM* generate_random_scalar(const EC_GROUP* grp);

// Convert SHA256(ID||si) to BN modulo order (H -> scalar)
BIGNUM* hash_to_bn(const EC_GROUP* grp, const std::string& s);

// EC point <-> octets (compressed)
std::vector<uint8_t> point_to_bytes(const EC_GROUP* grp, const EC_POINT* pt);
EC_POINT* bytes_to_point(const EC_GROUP* grp, const std::vector<uint8_t>& bytes);

// BN -> bytes and back
std::vector<uint8_t> bn_to_bytes(const BIGNUM* bn, int len = 0);
BIGNUM* bytes_to_bn(const std::vector<uint8_t>& b);

// point arithmetic
EC_POINT* scalar_mul_generator(const EC_GROUP* grp, const BIGNUM* k);
EC_POINT* scalar_mul_point(const EC_GROUP* grp, const BIGNUM* k, const EC_POINT* pt);
EC_POINT* point_add(const EC_GROUP* grp, const EC_POINT* a, const EC_POINT* b);
EC_POINT* point_sub(const EC_GROUP* grp, const EC_POINT* a, const EC_POINT* b);

// bn arithmetic
BIGNUM* bn_mod_add(const EC_GROUP* grp, const BIGNUM* a, const BIGNUM* b);
BIGNUM* bn_mod_inverse(const EC_GROUP* grp, const BIGNUM* a);

// hash/hmac
std::vector<uint8_t>
sha256(const std::vector<uint8_t>& data);
std::vector<uint8_t>
hmac_sha256(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data);

// authenticated symmetric encryption used for registration (Ekis / Dk)
// We'll derive two keys from a point: one for AES-256-CBC encryption, one for HMAC.
aes_package aes_encrypt_with_key
(const std::vector<uint8_t>& key_64, const std::vector<uint8_t>& plaintext);
bool aes_decrypt_with_key
(const std::vector<uint8_t>& key_64, const aes_package& pkg, std::vector<uint8_t>& out_plain);

// KDF: uses SHA512 and returns 64 bytes: first 32 -> K1 (HMAC key), next 32 -> SK
std::vector<uint8_t> kdf_sha512(const std::vector<uint8_t>& data);

// utilities
std::string to_hex(const std::vector<uint8_t>& v);

} // namespace crypto
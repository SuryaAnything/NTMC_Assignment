// crypto_utils.cpp
#include "crypto_utils.h"
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/aes.h>
#include <cstring>
#include <iostream>

using namespace std;
namespace crypto {

EC_GROUP* create_group() {
    // prime256v1 (secp256r1)
    EC_GROUP* g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_GROUP_set_asn1_flag(g, OPENSSL_EC_NAMED_CURVE);
    return g;
}

void free_group(EC_GROUP* g) { EC_GROUP_free(g); }

BIGNUM* bn_new() { return BN_new(); }
void bn_free(BIGNUM* bn) { BN_free(bn); }

BIGNUM* generate_random_scalar(const EC_GROUP* grp) {
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* order = BN_new();
    BIGNUM* r = BN_new();
    EC_GROUP_get_order(grp, order, ctx);
    // generate 1..order-1
    do {
        BN_rand_range(r, order);
    } while (BN_is_zero(r));
    BN_free(order);
    BN_CTX_free(ctx);
    return r;
}

BIGNUM* hash_to_bn(const EC_GROUP* grp, const std::string& s) {
    // H = SHA256(s); interpret as big-endian integer; mod order
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), digest);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* bn = BN_bin2bn(digest, SHA256_DIGEST_LENGTH, NULL);
    BIGNUM* order = BN_new();
    EC_GROUP_get_order(grp, order, ctx);
    BN_mod(bn, bn, order, ctx);
    if (BN_is_zero(bn)) BN_one(bn); // avoid 0
    BN_free(order);
    BN_CTX_free(ctx);
    return bn;
}

vector<uint8_t> point_to_bytes(const EC_GROUP* grp, const EC_POINT* pt) {
    BN_CTX* ctx = BN_CTX_new();
    size_t sz = EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, NULL, 0, ctx);
    vector<uint8_t> out(sz);
    EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, out.data(), out.size(), ctx);
    BN_CTX_free(ctx);
    return out;
}

EC_POINT* bytes_to_point(const EC_GROUP* grp, const vector<uint8_t>& bytes) {
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* pt = EC_POINT_new(grp);
    if (!EC_POINT_oct2point(grp, pt, bytes.data(), bytes.size(), ctx)) {
        EC_POINT_free(pt);
        pt = nullptr;
    }
    BN_CTX_free(ctx);
    return pt;
}

vector<uint8_t> bn_to_bytes(const BIGNUM* bn, int len) {
    int bn_len = BN_num_bytes(bn);
    int out_len = (len > 0) ? len : bn_len;
    vector<uint8_t> out(out_len);
    BN_bn2binpad(bn, out.data(), out_len);
    return out;
}
BIGNUM* bytes_to_bn(const vector<uint8_t>& b) {
    return BN_bin2bn(b.data(), b.size(), NULL);
}

EC_POINT* scalar_mul_generator(const EC_GROUP* grp, const BIGNUM* k) {
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* R = EC_POINT_new(grp);
    // R = k * G
    EC_POINT_mul(grp, R, k, NULL, NULL, ctx);
    BN_CTX_free(ctx);
    return R;
}

EC_POINT* scalar_mul_point(const EC_GROUP* grp, const BIGNUM* k, const EC_POINT* pt) {
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* R = EC_POINT_new(grp);
    // R = k * pt
    EC_POINT_mul(grp, R, NULL, pt, k, ctx);
    BN_CTX_free(ctx);
    return R;
}

EC_POINT* point_add(const EC_GROUP* grp, const EC_POINT* a, const EC_POINT* b) {
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* r = EC_POINT_new(grp);
    EC_POINT_add(grp, r, a, b, ctx);
    BN_CTX_free(ctx);
    return r;
}

EC_POINT* point_sub(const EC_GROUP* grp, const EC_POINT* a, const EC_POINT* b) {
    // r = a - b = a + (-b)
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* negb = EC_POINT_new(grp);
    EC_POINT_copy(negb, b);
    EC_POINT_invert(grp, negb, ctx);
    EC_POINT* r = EC_POINT_new(grp);
    EC_POINT_add(grp, r, a, negb, ctx);
    EC_POINT_free(negb);
    BN_CTX_free(ctx);
    return r;
}

BIGNUM* bn_mod_add(const EC_GROUP* grp, const BIGNUM* a, const BIGNUM* b) {
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* order = BN_new();
    BIGNUM* r = BN_new();
    EC_GROUP_get_order(grp, order, ctx);
    BN_mod_add(r, a, b, order, ctx);
    BN_free(order);
    BN_CTX_free(ctx);
    return r;
}

BIGNUM* bn_mod_inverse(const EC_GROUP* grp, const BIGNUM* a) {
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* order = BN_new();
    EC_GROUP_get_order(grp, order, ctx);
    BIGNUM* inv = BN_new();
    BN_mod_inverse(inv, a, order, ctx);
    BN_free(order);
    BN_CTX_free(ctx);
    return inv;
}

vector<uint8_t> sha256(const vector<uint8_t>& data) {
    vector<uint8_t> out(SHA256_DIGEST_LENGTH);
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data.data(), data.size());
    SHA256_Final(out.data(), &ctx);
    return out;
}

vector<uint8_t> hmac_sha256(const vector<uint8_t>& key, const vector<uint8_t>& data) {
    unsigned int len = 0;
    unsigned char tmp[EVP_MAX_MD_SIZE];
    HMAC_CTX* ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key.data(), key.size(), EVP_sha256(), NULL);
    HMAC_Update(ctx, data.data(), data.size());
    HMAC_Final(ctx, tmp, &len);
    HMAC_CTX_free(ctx);
    return vector<uint8_t>(tmp, tmp + len);
}

aes_package aes_encrypt_with_key(const vector<uint8_t>& key_64, const vector<uint8_t>& plaintext) {
    // We split key_64 (64 bytes) into two 32-byte keys:
    // enc_key (32) for AES-256-CBC and mac_key (32) for HMAC-SHA256
    aes_package pkg;
    pkg.iv.resize(16);
    RAND_bytes(pkg.iv.data(), pkg.iv.size());
    vector<uint8_t> enc_key(key_64.begin(), key_64.begin()+32);
    vector<uint8_t> mac_key(key_64.begin()+32, key_64.begin()+64);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, enc_key.data(), pkg.iv.data());

    int outlen = plaintext.size() + AES_BLOCK_SIZE;
    pkg.ciphertext.resize(outlen);
    int len = 0;
    EVP_EncryptUpdate(ctx, pkg.ciphertext.data(), &len, plaintext.data(), plaintext.size());
    int final_len = 0;
    EVP_EncryptFinal_ex(ctx, pkg.ciphertext.data() + len, &final_len);
    pkg.ciphertext.resize(len + final_len);
    EVP_CIPHER_CTX_free(ctx);

    // compute HMAC over iv || ciphertext
    vector<uint8_t> to_mac;
    to_mac.reserve(pkg.iv.size() + pkg.ciphertext.size());
    to_mac.insert(to_mac.end(), pkg.iv.begin(), pkg.iv.end());
    to_mac.insert(to_mac.end(), pkg.ciphertext.begin(), pkg.ciphertext.end());
    pkg.hmac = hmac_sha256(mac_key, to_mac);

    return pkg;
}

bool aes_decrypt_with_key(const vector<uint8_t>& key_64, const aes_package& pkg, vector<uint8_t>& out_plain) {
    vector<uint8_t> enc_key(key_64.begin(), key_64.begin()+32);
    vector<uint8_t> mac_key(key_64.begin()+32, key_64.begin()+64);

    // verify HMAC
    vector<uint8_t> to_mac;
    to_mac.reserve(pkg.iv.size() + pkg.ciphertext.size());
    to_mac.insert(to_mac.end(), pkg.iv.begin(), pkg.iv.end());
    to_mac.insert(to_mac.end(), pkg.ciphertext.begin(), pkg.ciphertext.end());
    auto mac_calc = hmac_sha256(mac_key, to_mac);
    if (mac_calc != pkg.hmac) return false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, enc_key.data(), pkg.iv.data());
    out_plain.assign(pkg.ciphertext.size(), 0);
    int len = 0;
    if (!EVP_DecryptUpdate(ctx, out_plain.data(), &len, pkg.ciphertext.data(), pkg.ciphertext.size())) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    int final_len = 0;
    if (!EVP_DecryptFinal_ex(ctx, out_plain.data() + len, &final_len)) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    out_plain.resize(len + final_len);
    EVP_CIPHER_CTX_free(ctx);
    return true;
}

vector<uint8_t> kdf_sha512(const vector<uint8_t>& data) {
    unsigned char digest[SHA512_DIGEST_LENGTH];
    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    SHA512_Update(&ctx, data.data(), data.size());
    SHA512_Final(digest, &ctx);
    return vector<uint8_t>(digest, digest + SHA512_DIGEST_LENGTH);
}

string to_hex(const vector<uint8_t>& v) {
    static const char* hexd = "0123456789abcdef";
    string s; s.reserve(v.size()*2);
    for (uint8_t c: v) {
        s.push_back(hexd[c >> 4]);
        s.push_back(hexd[c & 0x0f]);
    }
    return s;
}

} // namespace crypto
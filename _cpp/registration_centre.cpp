#include "registration_centre.h"
#include <iostream>
#include <sstream>

using namespace std;

RegistrationCentre::RegistrationCentre() {
    grp_ = crypto::create_group();
    sk_ = crypto::generate_random_scalar(grp_);
    PK_ = crypto::scalar_mul_generator(grp_, sk_); // PK = sk * P
}

RegistrationCentre::~RegistrationCentre() {
    for (auto &kv: pair_xij_) BN_free(kv.second);
    EC_POINT_free(PK_);
    BN_free(sk_);
    crypto::free_group(grp_);
}

string RegistrationCentre::pair_key(const string& a, const string& b) const {
    return a + "|" + b;
}

vector<uint8_t> RegistrationCentre::get_rc_pk_bytes() const {
    return crypto::point_to_bytes(grp_, PK_);
}

string RegistrationCentre::rc_pk_hex() const {
    auto b = get_rc_pk_bytes();
    return crypto::to_hex(b);
}

rc_sm_reply RegistrationCentre::process_sm_registration(
    const crypto::aes_package& ekis_pkg,
    const vector<uint8_t>& zi_bytes,
    const string& expected_sp_id)
{
    // Step S2 in paper (RC side). From zi_bytes compute kis* = sk^{-1} * Zi
    rc_sm_reply reply;
    EC_POINT* Zi = crypto::bytes_to_point(grp_, zi_bytes);
    if (!Zi) throw runtime_error("RC: invalid Zi bytes");

    // inverse sk
    BIGNUM* sk_inv = crypto::bn_mod_inverse(grp_, sk_); // sk^{-1} mod order
    // kis* = sk^{-1} * Zi
    EC_POINT* kis_star = crypto::scalar_mul_point(grp_, sk_inv, Zi);

    // derive symmetric key from kis* for Ekis
    auto kis_bytes = crypto::point_to_bytes(grp_, kis_star);
    auto kis_k64 = crypto::kdf_sha512(kis_bytes); // 64 bytes -> enc+mac key

    // decrypt ekis_pkg => plaintext should be IDSM (string)
    vector<uint8_t> plaintext;
    bool ok = crypto::aes_decrypt_with_key(kis_k64, ekis_pkg, plaintext);
    if (!ok) {
        throw runtime_error("RC: failed to decrypt Ekis");
    }
    string idsm(reinterpret_cast<char*>(plaintext.data()), plaintext.size());

    // choose xij random scalar and store in pair map
    string key = pair_key(idsm, expected_sp_id);
    BIGNUM* xij = crypto::generate_random_scalar(grp_);
    pair_xij_[key] = BN_dup(xij);

    // compute Yi = xij * P + kis*
    EC_POINT* xijP = crypto::scalar_mul_generator(grp_, xij);
    EC_POINT* Yi = crypto::point_add(grp_, xijP, kis_star);

    // serialize Yi and xij for placing inside Mi
    vector<uint8_t> yi_bytes = crypto::point_to_bytes(grp_, Yi);
    vector<uint8_t> xij_bytes = crypto::bn_to_bytes(xij);

    // prepare plaintext = IDSM || '|' || Yi_len (4 bytes) || Yi || xij_len (4) || xij
    vector<uint8_t> payload;
    payload.insert(payload.end(), idsm.begin(), idsm.end());
    payload.push_back('|');
    // Yi length + Yi
    uint32_t yi_len = (uint32_t)yi_bytes.size();
    payload.insert(payload.end(), reinterpret_cast<uint8_t*>(&yi_len), reinterpret_cast<uint8_t*>(&yi_len) + 4);
    payload.insert(payload.end(), yi_bytes.begin(), yi_bytes.end());
    // xij length + xij
    uint32_t x_len = (uint32_t)xij_bytes.size();
    payload.insert(payload.end(), reinterpret_cast<uint8_t*>(&x_len), reinterpret_cast<uint8_t*>(&x_len) + 4);
    payload.insert(payload.end(), xij_bytes.begin(), xij_bytes.end());

    // Encrypt payload with kis_k64 -> Mi
    reply.mi_pkg = crypto::aes_encrypt_with_key(kis_k64, payload);
    reply.yi_bytes = yi_bytes;

    // cleanup
    BN_free(sk_inv);
    EC_POINT_free(kis_star);
    EC_POINT_free(Zi);
    EC_POINT_free(xijP);
    EC_POINT_free(Yi);
    BN_free(xij);

    return reply;
}

rc_sp_reply RegistrationCentre::process_sp_registration(
    const crypto::aes_package& ekjs_pkg,
    const vector<uint8_t>& zj_bytes,
    const string& sm_id,
    const string& sp_id)
{
    // S2: compute ksj* = sk^{-1} * Zj, decrypt Ekjs(IDSP)
    rc_sp_reply reply;
    EC_POINT* Zj = crypto::bytes_to_point(grp_, zj_bytes);
    if (!Zj) throw runtime_error("RC: invalid Zj bytes");
    BIGNUM* sk_inv = crypto::bn_mod_inverse(grp_, sk_);
    EC_POINT* ksj_star = crypto::scalar_mul_point(grp_, sk_inv, Zj);
    auto ksj_bytes = crypto::point_to_bytes(grp_, ksj_star);
    auto ksj_k64 = crypto::kdf_sha512(ksj_bytes);

    vector<uint8_t> plaintext;
    if (!crypto::aes_decrypt_with_key(ksj_k64, ekjs_pkg, plaintext)) {
        throw runtime_error("RC: failed to decrypt Ekjs");
    }
    string idsp(reinterpret_cast<char*>(plaintext.data()), plaintext.size());

    // retrieve xij for pair (sm_id|sp_id)
    string key = pair_key(sm_id, sp_id);
    if (pair_xij_.find(key) == pair_xij_.end()) {
        // If not exist, create (rare in our simulation)
        pair_xij_[key] = crypto::generate_random_scalar(grp_);
    }
    BIGNUM* xij = BN_dup(pair_xij_[key]);

    // compute Yj = xij * P + ksj*
    EC_POINT* xijP = crypto::scalar_mul_generator(grp_, xij);
    EC_POINT* Yj = crypto::point_add(grp_, xijP, ksj_star);

    // payload = IDSP || | || Yj_len || Yj || xij_len || xij
    vector<uint8_t> yj_bytes = crypto::point_to_bytes(grp_, Yj);
    vector<uint8_t> xij_bytes = crypto::bn_to_bytes(xij);

    vector<uint8_t> payload;
    payload.insert(payload.end(), idsp.begin(), idsp.end());
    payload.push_back('|');
    uint32_t y_len = (uint32_t)yj_bytes.size();
    payload.insert(payload.end(), reinterpret_cast<uint8_t*>(&y_len), reinterpret_cast<uint8_t*>(&y_len) + 4);
    payload.insert(payload.end(), yj_bytes.begin(), yj_bytes.end());
    uint32_t x_len = (uint32_t)xij_bytes.size();
    payload.insert(payload.end(), reinterpret_cast<uint8_t*>(&x_len), reinterpret_cast<uint8_t*>(&x_len) + 4);
    payload.insert(payload.end(), xij_bytes.begin(), xij_bytes.end());

    reply.mj_pkg = crypto::aes_encrypt_with_key(ksj_k64, payload);
    reply.yj_bytes = yj_bytes;

    // cleanup
    BN_free(sk_inv);
    EC_POINT_free(ksj_star);
    EC_POINT_free(Zj);
    EC_POINT_free(xijP);
    EC_POINT_free(Yj);
    BN_free(xij);

    return reply;
}

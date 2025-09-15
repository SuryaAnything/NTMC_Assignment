// node.cpp
#include "node.h"
#include <iostream>
#include <cstring>
#include <cassert>
#include <algorithm>
#include <cstdint>

using namespace std;
using namespace crypto;

static uint32_t epoch_now() {
    return (uint32_t)time(nullptr);
}

// ---------------- SmartMeter ----------------
SmartMeter::SmartMeter(const std::string& id, const std::vector<uint8_t>& rc_pk_bytes)
: id_(id), yi_(nullptr), Yi_(nullptr), Xij_(nullptr),
rc_pk_bytes_(rc_pk_bytes), grp_(create_group()), last_r1_(nullptr), last_M1_(nullptr)
{
}

SmartMeter::~SmartMeter() {
    if (yi_) BN_free(yi_);
    if (Yi_) EC_POINT_free(Yi_);
    if (Xij_) EC_POINT_free(Xij_);
    if (last_r1_) BN_free(last_r1_);
    if (last_M1_) EC_POINT_free(last_M1_);
    free_group(grp_);
}

void SmartMeter::set_pair_info(const string& sp_id) { sp_id_ = sp_id; }

// Prepare registration package:
// S1 (paper): SM selects si, computes Zi = H(ID||si) * PK ; kis = H(ID||si) * P ; Ekis(ID)
void SmartMeter::prepare_registration_package(aes_package& ekis_pkg, vector<uint8_t>& zi_bytes) {
    // pick random si (we store as string for deterministic hash)
    si_str_ = "si_" + to_string((unsigned long)rand()); // simple entropy for demo
    // H = H(ID || si)
    string conc = id_ + "|" + si_str_;
    BIGNUM* hbn = hash_to_bn(grp_, conc);
    // Zi = H * PK    (we need RC's PK point)
    EC_POINT* PK = bytes_to_point(grp_, rc_pk_bytes_);
    EC_POINT* Zi_pt = scalar_mul_point(grp_, hbn, PK);
    zi_bytes = point_to_bytes(grp_, Zi_pt);

    // kis = H * P
    EC_POINT* kis_pt = scalar_mul_generator(grp_, hbn);

    // derive key64 from kis for Ekis
    auto kis_b = point_to_bytes(grp_, kis_pt);
    auto kis_k64 = kdf_sha512(kis_b);

    // Ekis encrypt IDSM (we encrypt just ID, RC will decrypt to get identity)
    vector<uint8_t> id_bytes(id_.begin(), id_.end());
    ekis_pkg = aes_encrypt_with_key(kis_k64, id_bytes);

    // cleanup
    BN_free(hbn);
    EC_POINT_free(Zi_pt);
    EC_POINT_free(kis_pt);
    EC_POINT_free(PK);
}

// Finalize registration with Mi from RC
void SmartMeter::finalize_registration_with_rc(const aes_package& mi_pkg, const vector<uint8_t>& zi_bytes, const EC_GROUP* grp, const string& sp_id) {
    // Recompute kis from si: kis = H(ID||si) * P
    string conc = id_ + "|" + si_str_;
    BIGNUM* hbn = hash_to_bn(grp_, conc);
    EC_POINT* kis_pt = scalar_mul_generator(grp_, hbn);

    // derive key and decrypt Mi
    auto kis_b = point_to_bytes(grp_, kis_pt);
    auto kis_k64 = kdf_sha512(kis_b);
    vector<uint8_t> payload;
    if (!aes_decrypt_with_key(kis_k64, mi_pkg, payload)) throw runtime_error("SM: failed to decrypt Mi");

    // parse payload: IDSM | '|' | Yi_len(4) | Yi | xij_len(4) | xij
    // We assume payload starts with IDSM string and '|' separator
    auto it = find(payload.begin(), payload.end(), static_cast<uint8_t>('|'));
    if (it == payload.end()) throw runtime_error("SM: Mi bad format");
    string idsm(payload.begin(), it);
    if (idsm != id_) throw runtime_error("SM: RC replied for different ID");

    auto iter = it + 1;
    if (iter + 4 > payload.end()) throw runtime_error("SM: Mi truncated (yi len)");
    uint32_t yi_len = *(uint32_t*)(&(*iter));
    iter += 4;
    if (iter + yi_len > payload.end()) throw runtime_error("SM: Yi truncated");
    vector<uint8_t> yi_bytes(iter, iter + yi_len);
    iter += yi_len;
    if (iter + 4 > payload.end()) throw runtime_error("SM: xij len missing");
    uint32_t x_len = *(uint32_t*)(&(*iter));
    iter += 4;
    if (iter + x_len > payload.end()) throw runtime_error("SM: xij truncated");
    vector<uint8_t> xij_bytes(iter, iter + x_len);

    // store Yi (point) and yi scalar = xij + H(ID||si)
    Yi_ = bytes_to_point(grp_, yi_bytes);
    BIGNUM* xij_bn = bytes_to_bn(xij_bytes);
    BIGNUM* Hbn = hash_to_bn(grp_, id_ + "|" + si_str_);
    yi_ = bn_mod_add(grp_, xij_bn, Hbn);

    // verify Yi == yi * P
    EC_POINT* check = scalar_mul_generator(grp_, yi_);
    BN_CTX* ctx = BN_CTX_new();
    if (0 == EC_POINT_cmp(grp_, check, Yi_, ctx)) {
        // ok
    } else {
        throw runtime_error("SM: Yi verification failed");
    }
    BN_CTX_free(ctx);

    // Xij = Yi - kis
    Xij_ = point_sub(grp_, Yi_, kis_pt);

    sp_id_ = sp_id;

    // cleanup
    BN_free(xij_bn);
    BN_free(Hbn);
    EC_POINT_free(kis_pt);
    BN_free(hbn);
    EC_POINT_free(check);
}

// create msg1 (paper S1): M1 = (r1 * yi) * P ; A1 = (r1 * yi) * Yj XOR h(Xij || T1)
// EIDSM = IDSM XOR h(M1) ; V1 = h(IDSM || IDSP || T1 || M1)
msg1_t SmartMeter::create_msg1(const vector<uint8_t>& yj_bytes, uint32_t time_now) {
    if (!Yi_ || !yi_) throw runtime_error("SM: not registered.");
    msg1_t m;
    // pick r1
    BIGNUM* r1 = generate_random_scalar(grp_);
    last_r1_ = BN_dup(r1);

    // s1 = r1 * yi (scalar multiplication mod order)
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* s1 = BN_new();
    BIGNUM* order = BN_new();
    EC_GROUP_get_order(grp_, order, ctx);
    BN_mod_mul(s1, r1, yi_, order, ctx);

    // M1_point = s1 * P (point)
    EC_POINT* M1_pt = scalar_mul_generator(grp_, s1);
    last_M1_ = EC_POINT_new(grp_);
    EC_POINT_copy(last_M1_, M1_pt);

    // compute A1_point = s1 * Yj
    EC_POINT* Yj_pt = bytes_to_point(grp_, yj_bytes);
    EC_POINT* A1_pt = scalar_mul_point(grp_, s1, Yj_pt);

    // serialize A1_pt and M1_pt
    auto A1_bytes = point_to_bytes(grp_, A1_pt);
    auto M1_bytes = point_to_bytes(grp_, M1_pt);

    // compute h(Xij || T1)
    auto Xij_bytes = point_to_bytes(grp_, Xij_);
    vector<uint8_t> tbytes(4);
    memcpy(tbytes.data(), &time_now, 4);
    vector<uint8_t> hx_input; hx_input.reserve(Xij_bytes.size() + 4);
    hx_input.insert(hx_input.end(), Xij_bytes.begin(), Xij_bytes.end());
    hx_input.insert(hx_input.end(), tbytes.begin(), tbytes.end());
    auto hx = sha256(hx_input);

    // A1 = A1_bytes XOR hx (trim or repeat hx if needed)
    vector<uint8_t> A1_xored(A1_bytes.size());
    for (size_t i=0;i<A1_bytes.size();++i) A1_xored[i] = A1_bytes[i] ^ hx[i % hx.size()];

    // EIDSM = IDSM XOR h(M1)
    auto h_m1 = sha256(M1_bytes);
    vector<uint8_t> eidsm_buf(id_.size());
    for (size_t i=0;i<id_.size();++i) eidsm_buf[i] = id_[i] ^ h_m1[i % h_m1.size()];

    // V1 = SHA256(IDSM || IDSP || T1 || M1_bytes)
    vector<uint8_t> v1_input;
    v1_input.insert(v1_input.end(), id_.begin(), id_.end());
    // IDSP will be appended by caller logically: in this simulation we have sp_id_
    v1_input.insert(v1_input.end(), sp_id_.begin(), sp_id_.end());
    v1_input.insert(v1_input.end(), tbytes.begin(), tbytes.end());
    v1_input.insert(v1_input.end(), M1_bytes.begin(), M1_bytes.end());
    auto v1_hash = sha256(v1_input);

    m.v1 = v1_hash;
    m.a1 = A1_xored;
    m.t1 = time_now;
    m.eidsm = eidsm_buf;

    // cleanup
    BN_free(s1); BN_free(order);
    EC_POINT_free(M1_pt); EC_POINT_free(A1_pt); EC_POINT_free(Yj_pt);
    BN_free(r1);
    BN_CTX_free(ctx);

    return m;
}

msg3_t SmartMeter::process_msg2_and_create_ack(const msg2_t& msg2, const vector<uint8_t>& expected_sp_y_bytes, uint32_t t3_out, vector<uint8_t>& out_session_key) {
    // Steps S3 in paper
    // 1) verify timestamp difference (omitted time-window checks in this simulation)
    // 2) M2' = yi^{-1} * (A2 XOR h(Xij||T2))
    // A2 is bytes that represent a point (XORed)
    // compute h(Xij || T2)
    auto Xij_b = point_to_bytes(grp_, Xij_);
    vector<uint8_t> tbytes(4);
    memcpy(tbytes.data(), &msg2.t2, 4);
    vector<uint8_t> hx_in;
    hx_in.insert(hx_in.end(), Xij_b.begin(), Xij_b.end());
    hx_in.insert(hx_in.end(), tbytes.begin(), tbytes.end());
    auto hx = sha256(hx_in);

    // XOR back to get A2_point bytes
    vector<uint8_t> A2_pt_bytes(msg2.a2.size());
    for (size_t i=0;i<msg2.a2.size();++i) A2_pt_bytes[i] = msg2.a2[i] ^ hx[i % hx.size()];

    // convert to EC_POINT
    EC_POINT* A2_pt = bytes_to_point(grp_, A2_pt_bytes);

    // compute yi^{-1}
    BIGNUM* yi_inv = bn_mod_inverse(grp_, yi_);
    EC_POINT* M2_pt = scalar_mul_point(grp_, yi_inv, A2_pt);

    // compute SS' = (r1 * yi) * M2'  where r1 stored in last_r1_ and r1*yi = s1 we can recompute
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* order = BN_new();
    EC_GROUP_get_order(grp_, order, ctx);
    BIGNUM* s1 = BN_new();
    BN_mod_mul(s1, last_r1_, yi_, order, ctx);

    // SS' = s1 * M2_pt
    EC_POINT* SS_pt = scalar_mul_point(grp_, s1, M2_pt);
    auto SS_bytes = point_to_bytes(grp_, SS_pt);

    // K = kdf(IDSM || IDSP || SS)
    vector<uint8_t> kdf_input;
    kdf_input.insert(kdf_input.end(), id_.begin(), id_.end());
    kdf_input.insert(kdf_input.end(), sp_id_.begin(), sp_id_.end());
    kdf_input.insert(kdf_input.end(), SS_bytes.begin(), SS_bytes.end());
    auto k64 = kdf_sha512(kdf_input);
    // K1 = k64[0..31], K2 = k64[32..63] (session key)
    vector<uint8_t> K1(k64.begin(), k64.begin()+32);
    vector<uint8_t> K2(k64.begin()+32, k64.begin()+64);

    // verify V2: msg2.v2 is HMAC(K1, IDSP || IDSM || T2 || M1 || M2 || SK)
    // We'll reconstruct bytes: IDSP || IDSM || T2 || M1 || M2 || SK and verify HMAC
    // obtain M1 bytes from last_M1_
    auto M1_bytes = point_to_bytes(grp_, last_M1_);
    auto M2_bytes = point_to_bytes(grp_, M2_pt);
    vector<uint8_t> v2_input;
    v2_input.insert(v2_input.end(), sp_id_.begin(), sp_id_.end());
    v2_input.insert(v2_input.end(), id_.begin(), id_.end());
    vector<uint8_t> t2bytes(4); memcpy(t2bytes.data(), &msg2.t2, 4);
    v2_input.insert(v2_input.end(), t2bytes.begin(), t2bytes.end());
    v2_input.insert(v2_input.end(), M1_bytes.begin(), M1_bytes.end());
    v2_input.insert(v2_input.end(), M2_bytes.begin(), M2_bytes.end());
    v2_input.insert(v2_input.end(), K2.begin(), K2.end()); // SK
    auto mac_calc = hmac_sha256(K1, v2_input);
    if (mac_calc != msg2.v2) {
        throw runtime_error("SM: V2 verification failed");
    }

    // produce Ack = HMAC(K1, IDSM || ID' SP || T3)
    vector<uint8_t> ack_input;
    ack_input.insert(ack_input.end(), id_.begin(), id_.end());
    ack_input.insert(ack_input.end(), sp_id_.begin(), sp_id_.end());
    vector<uint8_t> t3b(4); memcpy(t3b.data(), &t3_out, 4);
    ack_input.insert(ack_input.end(), t3b.begin(), t3b.end());
    auto ack = hmac_sha256(K1, ack_input);

    msg3_t ack_msg;
    ack_msg.ack = ack;
    ack_msg.t3 = t3_out;

    // store session key output
    out_session_key = K2;
    last_session_key_ = K2;

    // cleanup
    BN_free(yi_inv);
    EC_POINT_free(A2_pt);
    EC_POINT_free(M2_pt);
    EC_POINT_free(SS_pt);
    BN_free(s1);
    BN_free(order);
    BN_CTX_free(ctx);

    msg3_t out = ack_msg;
    return out;
}

// ---------------- ServiceProvider ----------------
ServiceProvider::ServiceProvider(const std::string& id, const std::vector<uint8_t>& rc_pk_bytes)
: id_(id), yj_(nullptr), Yj_(nullptr), Xji_(nullptr), rc_pk_bytes_(rc_pk_bytes), grp_(create_group()), last_r2_(nullptr), last_M2_(nullptr)
{
}

ServiceProvider::~ServiceProvider() {
    if (yj_) BN_free(yj_);
    if (Yj_) EC_POINT_free(Yj_);
    if (Xji_) EC_POINT_free(Xji_);
    if (last_r2_) BN_free(last_r2_);
    if (last_M2_) EC_POINT_free(last_M2_);
    free_group(grp_);
}

void ServiceProvider::prepare_registration_package(aes_package& ekjs_pkg, vector<uint8_t>& zj_bytes) {
    // follow same registration as SM but for SP
    sj_str_ = "sj_" + to_string((unsigned long)rand());
    string conc = id_ + "|" + sj_str_;
    BIGNUM* hbn = hash_to_bn(grp_, conc);
    EC_POINT* PK = bytes_to_point(grp_, rc_pk_bytes_);
    EC_POINT* Zj_pt = scalar_mul_point(grp_, hbn, PK);
    zj_bytes = point_to_bytes(grp_, Zj_pt);
    EC_POINT* ksj_pt = scalar_mul_generator(grp_, hbn);
    auto ksj_b = point_to_bytes(grp_, ksj_pt);
    auto ksj_k64 = kdf_sha512(ksj_b);
    vector<uint8_t> id_bytes(id_.begin(), id_.end());
    ekjs_pkg = aes_encrypt_with_key(ksj_k64, id_bytes);

    BN_free(hbn);
    EC_POINT_free(PK);
    EC_POINT_free(Zj_pt);
    EC_POINT_free(ksj_pt);
}

void ServiceProvider::finalize_registration_with_rc(const aes_package& mj_pkg, const vector<uint8_t>& zj_bytes, const EC_GROUP* grp, const string& sm_id) {
    // decrypt mj with ksj derived from sj
    string conc = id_ + "|" + sj_str_;
    BIGNUM* hbn = hash_to_bn(grp_, conc);
    EC_POINT* ksj_pt = scalar_mul_generator(grp_, hbn);
    auto ksj_b = point_to_bytes(grp_, ksj_pt);
    auto ksj_k64 = kdf_sha512(ksj_b);

    vector<uint8_t> payload;
    if (!aes_decrypt_with_key(ksj_k64, mj_pkg, payload)) throw runtime_error("SP: failed to decrypt Mj");

    // parse payload same as SM parsing
    auto it = find(payload.begin(), payload.end(), (uint8_t)'|');
    if (it == payload.end()) throw runtime_error("SP: Mj bad format");
    string idsp(payload.begin(), it);
    if (idsp != id_) throw runtime_error("SP: RC replied for different ID");

    auto iter = it + 1;
    uint32_t y_len = *(uint32_t*)(&(*iter)); iter += 4;
    vector<uint8_t> yj_bytes(iter, iter + y_len); iter += y_len;
    uint32_t x_len = *(uint32_t*)(&(*iter)); iter += 4;
    vector<uint8_t> xij_bytes(iter, iter + x_len);

    Yj_ = bytes_to_point(grp_, yj_bytes);
    BIGNUM* xij_bn = bytes_to_bn(xij_bytes);
    BIGNUM* Hbn = hash_to_bn(grp_, id_ + "|" + sj_str_);
    yj_ = bn_mod_add(grp_, xij_bn, Hbn); // yj = xij + H(id|sj)

    // verify Yj == yj * P
    EC_POINT* check = scalar_mul_generator(grp_, yj_);
    BN_CTX* ctx = BN_CTX_new();
    if (0 == EC_POINT_cmp(grp_, check, Yj_, ctx)) {
        // ok
    } else {
        throw runtime_error("SP: Yj verification failed");
    }
    BN_CTX_free(ctx);

    // Xji = Yj - ksj
    Xji_ = point_sub(grp_, Yj_, ksj_pt);

    sm_id_ = sm_id;

    BN_free(xij_bn);
    BN_free(Hbn);
    EC_POINT_free(ksj_pt);
    BN_free(hbn);
    EC_POINT_free(check);
}

// process msg1 (paper S2) and create msg2
msg2_t ServiceProvider::process_msg1_and_create_msg2(const msg1_t& msg1, const vector<uint8_t>& yi_bytes, uint32_t time_now, vector<uint8_t>& out_session_key) {
    // verify time window omitted for brevity
    // compute M1' = yj^{-1} * (A1 XOR h(Xji||T1))
    auto Xji_b = point_to_bytes(grp_, Xji_);
    vector<uint8_t> tbytes(4); memcpy(tbytes.data(), &msg1.t1, 4);
    vector<uint8_t> hx_in; hx_in.insert(hx_in.end(), Xji_b.begin(), Xji_b.end()); hx_in.insert(hx_in.end(), tbytes.begin(), tbytes.end());
    auto hx = sha256(hx_in);
    vector<uint8_t> A1_pt_bytes(msg1.a1.size());
    for (size_t i=0;i<msg1.a1.size();++i) A1_pt_bytes[i] = msg1.a1[i] ^ hx[i % hx.size()];
    EC_POINT* A1_pt = bytes_to_point(grp_, A1_pt_bytes);

    BIGNUM* yj_inv = bn_mod_inverse(grp_, yj_);
    EC_POINT* M1_pt = scalar_mul_point(grp_, yj_inv, A1_pt);

    // recover IDSM = EIDSM XOR h(M1)
    auto M1_bytes = point_to_bytes(grp_, M1_pt);
    auto h_m1 = sha256(M1_bytes);
    string recovered_id;
    recovered_id.resize(msg1.eidsm.size());
    for (size_t i=0;i<msg1.eidsm.size();++i) recovered_id[i] = msg1.eidsm[i] ^ h_m1[i % h_m1.size()];
    // verify V1 = H(IDSM || IDSP || T1 || M1)
    vector<uint8_t> v1_input;
    v1_input.insert(v1_input.end(), recovered_id.begin(), recovered_id.end());
    v1_input.insert(v1_input.end(), id_.begin(), id_.end());
    vector<uint8_t> t1b(4); memcpy(t1b.data(), &msg1.t1, 4);
    v1_input.insert(v1_input.end(), t1b.begin(), t1b.end());
    v1_input.insert(v1_input.end(), M1_bytes.begin(), M1_bytes.end());
    auto v1_calc = sha256(v1_input);
    if (v1_calc != msg1.v1) throw runtime_error("SP: V1 verification failed");

    // now choose r2 and compute M2 = (r2 * yj) * P
    BIGNUM* r2 = generate_random_scalar(grp_);
    last_r2_ = BN_dup(r2);

    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* order = BN_new();
    EC_GROUP_get_order(grp_, order, ctx);
    BIGNUM* s2 = BN_new();
    BN_mod_mul(s2, r2, yj_, order, ctx);

    EC_POINT* M2_pt = scalar_mul_generator(grp_, s2);
    last_M2_ = EC_POINT_new(grp_);
    EC_POINT_copy(last_M2_, M2_pt);

    // A2 = s2 * Yi XOR h(Xji || T2)
    // Yi is provided by caller (yi_bytes param)
    EC_POINT* Yi_pt = bytes_to_point(grp_, yi_bytes);
    EC_POINT* A2_pt = scalar_mul_point(grp_, s2, Yi_pt);
    auto A2_bytes = point_to_bytes(grp_, A2_pt);

    vector<uint8_t> t2b(4); memcpy(t2b.data(), &time_now, 4);
    vector<uint8_t> hx2_in; hx2_in.insert(hx2_in.end(), Xji_b.begin(), Xji_b.end()); hx2_in.insert(hx2_in.end(), t2b.begin(), t2b.end());
    auto hx2 = sha256(hx2_in);
    vector<uint8_t> A2_xored(A2_bytes.size());
    for (size_t i=0;i<A2_bytes.size();++i) A2_xored[i] = A2_bytes[i] ^ hx2[i % hx2.size()];

    // EIDSP = IDSP XOR h(M2)
    auto M2_bytes = point_to_bytes(grp_, M2_pt);
    auto h_m2 = sha256(M2_bytes);
    vector<uint8_t> eidsp_buf(id_.size());
    for (size_t i=0;i<id_.size();++i) eidsp_buf[i] = id_[i] ^ h_m2[i % h_m2.size()];

    // SS = s2 * M1 (shared secret)
    EC_POINT* SS_pt = scalar_mul_point(grp_, s2, M1_pt);
    auto SS_bytes = point_to_bytes(grp_, SS_pt);

    // K = kdf(IDSM || IDSP || SS) -> K1 (hmac key), K2 (session key)
    vector<uint8_t> kdf_input;
    kdf_input.insert(kdf_input.end(), recovered_id.begin(), recovered_id.end());
    kdf_input.insert(kdf_input.end(), id_.begin(), id_.end());
    kdf_input.insert(kdf_input.end(), SS_bytes.begin(), SS_bytes.end());
    auto k64 = kdf_sha512(kdf_input);
    vector<uint8_t> K1(k64.begin(), k64.begin()+32);
    vector<uint8_t> K2(k64.begin()+32, k64.begin()+64);

    // V2 = HMAC(K1, IDSP || IDSM || T2 || M1 || M2 || SK)
    vector<uint8_t> v2_input;
    v2_input.insert(v2_input.end(), id_.begin(), id_.end());
    v2_input.insert(v2_input.end(), recovered_id.begin(), recovered_id.end());
    v2_input.insert(v2_input.end(), t2b.begin(), t2b.end());
    v2_input.insert(v2_input.end(), M1_bytes.begin(), M1_bytes.end());
    v2_input.insert(v2_input.end(), M2_bytes.begin(), M2_bytes.end());
    v2_input.insert(v2_input.end(), K2.begin(), K2.end());
    auto v2_mac = hmac_sha256(K1, v2_input);

    msg2_t out;
    out.v2 = v2_mac;
    out.t2 = time_now;
    out.a2 = A2_xored;
    out.eidsp = eidsp_buf;

    out_session_key = K2;
    last_session_key_ = K2;

    // cleanup
    EC_POINT_free(M1_pt); EC_POINT_free(A1_pt); EC_POINT_free(A2_pt);
    BN_free(yj_inv); BN_free(r2); BN_free(s2); BN_free(order);
    EC_POINT_free(Yi_pt); EC_POINT_free(SS_pt); EC_POINT_free(M2_pt);
    BN_CTX_free(ctx);

    return out;
}

bool ServiceProvider::process_msg3(const msg3_t& msg3, const vector<uint8_t>& expected_k1, uint32_t t4) {
    // verifyAck: HMAC(K1, IDSM || ID' SP || T3)
    vector<uint8_t> in;
    in.insert(in.end(), sm_id_.begin(), sm_id_.end());
    in.insert(in.end(), id_.begin(), id_.end());
    vector<uint8_t> t3b(4); memcpy(t3b.data(), &msg3.t3, 4);
    in.insert(in.end(), t3b.begin(), t3b.end());

    auto mac = hmac_sha256(expected_k1, in);
    return mac == msg3.ack;
}
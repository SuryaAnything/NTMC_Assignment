#pragma once
// node.h
// Implements SmartMeter and ServiceProvider types with the following capabilities:
//  - prepare registration package (Ekis, Zi) to send to RC
//  - finalize registration on receiving Mi from RC (decrypt and store yi, Yi, Xij)
//  - perform AKA phase (create msg1, process msg1 -> create msg2, process msg2 -> msg3)
//  - verify hmac/mac and session key
//
// Naming: snake_case for functions and variables; classes are SentenceCase as you prefer.

#include "crypto_utils.h"
#include <string>
#include <optional>
#include <chrono>

struct msg1_t {
    std::vector<uint8_t> v1;   // SHA256 hash bytes (we will use 32 bytes)
    std::vector<uint8_t> a1;   // XOR'ed point bytes as per paper
    uint32_t t1;
    std::vector<uint8_t> eidsm; // EIDSM bytes
};

struct msg2_t {
    std::vector<uint8_t> v2;    // HMAC bytes
    uint32_t t2;
    std::vector<uint8_t> a2;
    std::vector<uint8_t> eidsp;
};

struct msg3_t {
    std::vector<uint8_t> ack; // HMAC
    uint32_t t3;
};

class SmartMeter {
public:
    SmartMeter(const std::string& id, const std::vector<uint8_t>& rc_pk_bytes);
    ~SmartMeter();

    // Prepare {Ekis(IDSM), Zi} to send to RC
    void prepare_registration_package(crypto::aes_package& ekis_pkg, std::vector<uint8_t>& zi_bytes);

    // finalize registration: consume Mi package from RC and si that SM knows
    void finalize_registration_with_rc(const crypto::aes_package& mi_pkg, const std::vector<uint8_t>& zi_bytes, const EC_GROUP* grp, const std::string& sp_id);

    // create msg1 for AKA phase targeting SP's public Yj (bytes)
    msg1_t create_msg1(const std::vector<uint8_t>& yj_bytes, uint32_t time_now);

    // process msg2 and produce msg3 ack
    msg3_t process_msg2_and_create_ack(const msg2_t& msg2, const std::vector<uint8_t>& expected_sp_y_bytes, uint32_t t3_out, std::vector<uint8_t>& out_session_key);

    // helper for ID update (re-run registration)
    void set_pair_info(const std::string& sp_id);

    // debug print
    std::string id() const { return id_; }

private:
    std::string id_;
    // ephemeral/random si used during registration (we store to recalc hashes)
    std::string si_str_;

    // stored long-term secrets after registration
    BIGNUM* yi_;       // scalar yi
    EC_POINT* Yi_;     // public point Yi = yi * P
    EC_POINT* Xij_;    // Yi - kis (i.e., xij * P)
    std::string sp_id_;

    std::vector<uint8_t> rc_pk_bytes_;
    EC_GROUP* grp_;

    // last ephemeral values used in msg1/msg2 exchange (for verification)
    BIGNUM* last_r1_;
    EC_POINT* last_M1_;
    std::vector<uint8_t> last_session_key_; // SK (K2)
};

class ServiceProvider {
public:
    ServiceProvider(const std::string& id, const std::vector<uint8_t>& rc_pk_bytes);
    ~ServiceProvider();

    // Prepare {Ekjs(IDSP), Zj} to send to RC
    void prepare_registration_package(crypto::aes_package& ekjs_pkg, std::vector<uint8_t>& zj_bytes);

    // finalize registration with Mi from RC (for SP)
    void finalize_registration_with_rc(const crypto::aes_package& mj_pkg, const std::vector<uint8_t>& zj_bytes, const EC_GROUP* grp, const std::string& sm_id);

    // process msg1 from SM and create msg2 reply
    msg2_t process_msg1_and_create_msg2(const msg1_t& msg1, const std::vector<uint8_t>& yi_bytes, uint32_t time_now, std::vector<uint8_t>& out_session_key);

    // process msg3 ack from SM to finalize
    bool process_msg3(const msg3_t& msg3, const std::vector<uint8_t>& expected_k1, uint32_t t4);

    std::string id() const { return id_; }

private:
    std::string id_;
    std::string sj_str_;

    BIGNUM* yj_;
    EC_POINT* Yj_;
    EC_POINT* Xji_;
    std::string sm_id_;

    std::vector<uint8_t> rc_pk_bytes_;
    EC_GROUP* grp_;

    // last ephemeral values
    BIGNUM* last_r2_;
    EC_POINT* last_M2_;
    std::vector<uint8_t> last_session_key_; // SK (K2)
};

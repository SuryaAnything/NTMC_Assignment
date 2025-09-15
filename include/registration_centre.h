#pragma once
// registration_centre.h
// Implements the RC (Registration Centre) that:
//  - creates system parameters (curve, generator)
//  - creates its long-term keypair (sk, PK)
//  - processes registration messages from SM / SP per the paper
// The class stores pairwise xij chosen for SM-SP pairs.

#include "crypto_utils.h"
#include <string>
#include <unordered_map>

struct rc_sm_reply {
    // Mi package returned to the SmartMeter (bytes encrypted with kis)
    crypto::aes_package mi_pkg;
    // For debug/tracing
    std::vector<uint8_t> yi_bytes;
};

struct rc_sp_reply {
    crypto::aes_package mj_pkg;
    std::vector<uint8_t> yj_bytes;
};

class RegistrationCentre {
public:
    RegistrationCentre();
    ~RegistrationCentre();

    // get public PK (point) as bytes to give to clients
    std::vector<uint8_t> get_rc_pk_bytes() const;

    // Process SM's registration: SM sends Ekis(IDSM) and Zi (point)
    // rc returns Mi = Ekis(IDSM || Yi || xij)
    // We keep xij stored keyed by pair (sm_id|sp_id) for later SP registration.
    rc_sm_reply process_sm_registration(
        const crypto::aes_package& ekis_pkg,
        const std::vector<uint8_t>& zi_bytes,
        const std::string& expected_sp_id);

    // Process SP's registration: SP sends Ekjs(IDSP) and Zj
    // RC recovers kis* (from earlier) and retrieves stored xij for pair
    rc_sp_reply process_sp_registration(
        const crypto::aes_package& ekjs_pkg,
        const std::vector<uint8_t>& zj_bytes,
        const std::string& sm_id,
        const std::string& sp_id);

    // For debugging
    std::string rc_pk_hex() const;

private:
    EC_GROUP* grp_;
    BIGNUM* sk_;        // RC private key scalar
    EC_POINT* PK_;      // RC public key point (sk * P)

    // map key "SM|SP" -> xij scalar (BN)
    std::unordered_map<std::string, BIGNUM*> pair_xij_;

    std::string pair_key(const std::string& a, const std::string& b) const;
};

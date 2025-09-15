#ifndef ENGINE_H
#define ENGINE_H

#include <string>
#include <vector>
#include <openssl/ec.h>

struct AKA_Msg1 {
    std::string V1;
    std::string A1;
    std::string T1;
    std::string EID_SM;
    std::string M1_pub_key;
};

struct AKA_Msg2 {
    std::string V2;
    std::string A2;
    std::string T2;
    std::string EID_SP;
};

class ProtocolEngine {
public:
    ProtocolEngine(const std::string& id, const std::string& partner_id,
        const std::string& y_hex, const std::string& X_hex,
        const std::string& partner_Y_hex);
    ~ProtocolEngine();

    // Protocol functions
    AKA_Msg1 generate_msg1();
    bool process_msg1_and_generate_msg2(const AKA_Msg1& msg1,
        AKA_Msg2& out_msg2);
    bool process_msg2_and_generate_ack(const AKA_Msg2& msg2,
        std::string& out_ack, std::string& out_T3);

private:
    // Internal state
    std::string id_;
    std::string partner_id_;
    EC_KEY* y_key_; // Our long-term private key
    EC_POINT* Y_partner_point_; // Partner's long-term public key
    std::vector<unsigned char> X_; // Secret from RC

    // Session-specific state
    EC_KEY* r_key_; // Our ephemeral private key (r1 or r2)
    EC_POINT* M_point_; // Our ephemeral public key (M1 or M2)
    std::vector<unsigned char> session_key_;
    std::vector<unsigned char> hmac_key_;
};

#endif // ENGINE_H
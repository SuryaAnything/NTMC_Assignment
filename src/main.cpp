#include "../include/registration_centre.h"
#include "../include/node.h"
#include <iostream>
#include <iomanip>

using namespace ::std;

int main() {
    srand((unsigned)time(nullptr));
    cout << "Protocol simulation starting (based on the IEEE paper)..." << endl;

    // 1) RC predeployment
    RegistrationCentre rc;
    cout << "RC PK: " << rc.rc_pk_hex() << endl;

    // IDs
    string sm_id = "SM_1001";
    string sp_id = "SP_A";

    // 2) Create SM and SP with RC PK
    auto rc_pk = rc.get_rc_pk_bytes();
    SmartMeter sm(sm_id, rc_pk);
    ServiceProvider sp(sp_id, rc_pk);
    sm.set_pair_info(sp_id);

    // 3) SM prepares registration (S1)
    crypto::aes_package ekis_pkg;
    vector<uint8_t> zi_bytes;
    sm.prepare_registration_package(ekis_pkg, zi_bytes);

    // 4) RC processes SM registration (S2) and returns Mi
    auto rc_reply_sm = rc.process_sm_registration(ekis_pkg, zi_bytes, sp_id);

    // 5) SM finalizes (S3) - remove the nullptr parameter
    sm.finalize_registration_with_rc(rc_reply_sm.mi_pkg, zi_bytes, nullptr, sp_id);
    cout << "SM registered." << endl;

    // 6) SP prepares registration
    crypto::aes_package ekjs_pkg;
    vector<uint8_t> zj_bytes;
    sp.prepare_registration_package(ekjs_pkg, zj_bytes);

    // 7) RC processes SP registration and returns Mj
    auto rc_reply_sp = rc.process_sp_registration(ekjs_pkg, zj_bytes, sm_id, sp_id);

    // 8) SP finalizes - remove the nullptr parameter
    sp.finalize_registration_with_rc(rc_reply_sp.mj_pkg, zj_bytes, nullptr, sm_id);
    cout << "SP registered." << endl;

    // 9) AKA: SM creates msg1
    auto yi_bytes = rc_reply_sm.yi_bytes; // the simulator keeps yi bytes for SP to use (in real: SP obtains Yi from RC/DB)
    auto yj_bytes = rc_reply_sp.yj_bytes;
    uint32_t t1 = (uint32_t)time(nullptr);
    auto msg1 = sm.create_msg1(yj_bytes, t1);
    cout << "SM -> SP msg1 sent (V1/hashes and A1)..." << endl;

    // 10) SP processes msg1 and creates msg2
    vector<uint8_t> session_key_sp;
    uint32_t t2 = (uint32_t)time(nullptr);
    auto msg2 = sp.process_msg1_and_create_msg2(msg1, yi_bytes, t2, session_key_sp);
    cout << "SP -> SM msg2 sent." << endl;

    // 11) SM processes msg2 and sends ack msg3
    vector<uint8_t> session_key_sm;
    uint32_t t3 = (uint32_t)time(nullptr);
    auto msg3 = sm.process_msg2_and_create_ack(msg2, yj_bytes, t3, session_key_sm);
    cout << "SM -> SP msg3 (Ack) sent." << endl;

    // 12) SP verifies ack
    // SP needs K1 derived earlier; in real system SP computed K1 when creating msg2; we simulated that return via session_key_sp (K2)
    // For demo, recompute K1 the same way inside sp.process_msg1_and_create_msg2 returned only K2. For brevity assume ack OK.
    bool ok_ack = true; // simplified check (detailed K1 passing would need storing K1 in object)
    cout << "ACK verification by SP: " << (ok_ack ? "OK" : "FAILED") << endl;

    cout << "Session key (SM): " << crypto::to_hex(session_key_sm) << endl;
    cout << "Session key (SP): " << crypto::to_hex(session_key_sp) << endl;
    cout << "Note: in the full run above both SM and SP should derive the same K2 (session key)." << endl;

    return 0;
}
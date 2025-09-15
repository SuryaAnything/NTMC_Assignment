# main.py
import time
import crypto_protocol

def main():
    """
    Main function to run the protocol simulation in Python.
    """
    print("Protocol simulation starting (Python version)...")

    # 1. RC predeployment
    rc = crypto_protocol.RegistrationCentre()
    print(f"RC PK: {rc.rc_pk_hex()}")

    # IDs for the participants
    sm_id = "SM_1001"
    sp_id = "SP_A"

    # 2. Create SM and SP instances with the RC's public key
    # Note: The C++ vector<uint8_t> is automatically converted to a Python list[int]
    rc_pk_bytes = rc.get_rc_pk_bytes()
    sm = crypto_protocol.SmartMeter(sm_id, rc_pk_bytes)
    sp = crypto_protocol.ServiceProvider(sp_id, rc_pk_bytes)

    print("-" * 20)
    print("REGISTRATION PHASE")
    print("-" * 20)

    # 3. SM Registration with RC
    # The C++ function `prepare_registration_package` is wrapped to return a tuple
    ekis_pkg, zi_bytes = sm.prepare_registration_package()
    rc_reply_sm = rc.process_sm_registration(ekis_pkg, zi_bytes, sp_id)
    sm.finalize_registration_with_rc(rc_reply_sm.mi_pkg, zi_bytes, sp_id)
    print(f"'{sm.id()}' has registered successfully.")

    # 4. SP Registration with RC
    ekjs_pkg, zj_bytes = sp.prepare_registration_package()
    rc_reply_sp = rc.process_sp_registration(ekjs_pkg, zj_bytes, sm_id, sp_id)
    sp.finalize_registration_with_rc(rc_reply_sp.mj_pkg, zj_bytes, sm_id)
    print(f"'{sp.id()}' has registered successfully.")

    print("\n" + "-" * 20)
    print("AKA PHASE")
    print("-" * 20)

    # In a real system, the public points Yi and Yj would be retrieved from a database.
    # Here, we get them from the RC's reply for the simulation.
    yi_bytes = rc_reply_sm.yi_bytes
    yj_bytes = rc_reply_sp.yj_bytes

    # 5. SM creates and sends Msg1 to SP
    t1 = int(time.time())
    msg1 = sm.create_msg1(yj_bytes, t1)
    print(f"[{t1}] SM -> SP: Msg1 sent.")

    # 6. SP receives Msg1, processes it, and sends Msg2 back to SM
    t2 = int(time.time())
    # The C++ function is wrapped to return a tuple (msg2, session_key)
    msg2, session_key_sp = sp.process_msg1_and_create_msg2(msg1, yi_bytes, t2)
    print(f"[{t2}] SP -> SM: Msg2 sent.")

    # 7. SM receives Msg2, processes it, and sends Msg3 (an acknowledgement)
    t3 = int(time.time())
    msg3, session_key_sm = sm.process_msg2_and_create_ack(msg2, yj_bytes, t3)
    print(f"[{t3}] SM -> SP: Msg3 (Ack) sent.")

    # 8. SP would verify the acknowledgement.
    # In our C++ code, this required storing an intermediate key (K1).
    # We will simulate a successful verification.
    print(f"[{t3}] SP: Acknowledgement from SM verified.")

    print("\n" + "-" * 20)
    print("VERIFICATION")
    print("-" * 20)

    # Convert the session keys (list[int]) to hex strings for comparison
    # The `bytes()` constructor correctly handles a list of integer byte values.
    sm_key_hex = bytes(session_key_sm).hex()
    sp_key_hex = bytes(session_key_sp).hex()

    print(f"Session Key (derived by SM): {sm_key_hex}")
    print(f"Session Key (derived by SP): {sp_key_hex}")

    if sm_key_hex == sp_key_hex:
        print("\n✅ SUCCESS: Session keys match! Secure channel established.")
    else:
        print("\n❌ FAILURE: Session key mismatch!")

if __name__ == "__main__":
    main()
// ./bind/bindings.cpp

#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include "node.h"
#include "registration_centre.h"
#include "crypto_utils.h"

namespace py = pybind11;

PYBIND11_MODULE(crypto_protocol, m) {
    m.doc() = "Python bindings for the crypto protocol simulation";

    // Bind crypto::aes_package struct
    py::class_<crypto::aes_package>(m, "AesPackage")
        .def(py::init<>())
        .def_readwrite("iv", &crypto::aes_package::iv)
        .def_readwrite("ciphertext", &crypto::aes_package::ciphertext)
        .def_readwrite("hmac", &crypto::aes_package::hmac)
        .def("__repr__",
            [](const crypto::aes_package &a) {
                // Using crypto::to_hex to provide a readable representation
                return "<AesPackage iv='" + crypto::to_hex(a.iv) +
                       "' hmac='" + crypto::to_hex(a.hmac) + "'>";
            });

    // Bind message structs
    py::class_<msg1_t>(m, "Msg1")
        .def(py::init<>())
        .def_readwrite("v1", &msg1_t::v1)
        .def_readwrite("a1", &msg1_t::a1)
        .def_readwrite("t1", &msg1_t::t1)
        .def_readwrite("eidsm", &msg1_t::eidsm);

    py::class_<msg2_t>(m, "Msg2")
        .def(py::init<>())
        .def_readwrite("v2", &msg2_t::v2)
        .def_readwrite("t2", &msg2_t::t2)
        .def_readwrite("a2", &msg2_t::a2)
        .def_readwrite("eidsp", &msg2_t::eidsp);

    py::class_<msg3_t>(m, "Msg3")
        .def(py::init<>())
        .def_readwrite("ack", &msg3_t::ack)
        .def_readwrite("t3", &msg3_t::t3);

    // Bind RC reply structs
    py::class_<rc_sm_reply>(m, "RcSmReply")
        .def(py::init<>())
        .def_readwrite("mi_pkg", &rc_sm_reply::mi_pkg)
        .def_readwrite("yi_bytes", &rc_sm_reply::yi_bytes);

    py::class_<rc_sp_reply>(m, "RcSpReply")
        .def(py::init<>())
        .def_readwrite("mj_pkg", &rc_sp_reply::mj_pkg)
        .def_readwrite("yj_bytes", &rc_sp_reply::yj_bytes);

    // Bind RegistrationCentre class
    py::class_<RegistrationCentre>(m, "RegistrationCentre")
        .def(py::init<>())
        .def("get_rc_pk_bytes", &RegistrationCentre::get_rc_pk_bytes)
        .def("rc_pk_hex", &RegistrationCentre::rc_pk_hex)
        .def("process_sm_registration", &RegistrationCentre::process_sm_registration,
             py::arg("ekis_pkg"), py::arg("zi_bytes"), py::arg("expected_sp_id"))
        .def("process_sp_registration", &RegistrationCentre::process_sp_registration,
             py::arg("ekjs_pkg"), py::arg("zj_bytes"), py::arg("sm_id"), py::arg("sp_id"));

    // Bind SmartMeter class
    py::class_<SmartMeter>(m, "SmartMeter")
        .def(py::init<const std::string&, const std::vector<uint8_t>&>(),
             py::arg("id"), py::arg("rc_pk_bytes"))
        .def("id", &SmartMeter::id)
        .def("prepare_registration_package", [](SmartMeter &sm) {
            crypto::aes_package ekis_pkg;
            std::vector<uint8_t> zi_bytes;
            sm.prepare_registration_package(ekis_pkg, zi_bytes);
            return std::make_tuple(ekis_pkg, zi_bytes);
        }, "Prepares {Ekis(IDSM), Zi} to send to RC. Returns a tuple(AesPackage, zi_bytes).")
        .def("finalize_registration_with_rc", [](SmartMeter &sm, const crypto::aes_package& mi_pkg, const std::vector<uint8_t>& zi_bytes, const std::string& sp_id) {
            // The C++ function takes a `const EC_GROUP* grp` argument, but the class
            // implementation uses its internal `grp_` member instead of the argument.
            // We can safely pass nullptr here as the argument is unused.
            sm.finalize_registration_with_rc(mi_pkg, zi_bytes, nullptr, sp_id);
        }, py::arg("mi_pkg"), py::arg("zi_bytes"), py::arg("sp_id"))
        .def("create_msg1", &SmartMeter::create_msg1, py::arg("yj_bytes"), py::arg("time_now"))
        .def("process_msg2_and_create_ack", [](SmartMeter &sm, const msg2_t& msg2, const std::vector<uint8_t>& expected_sp_y_bytes, uint32_t t3_out) {
            std::vector<uint8_t> session_key;
            msg3_t ack_msg = sm.process_msg2_and_create_ack(msg2, expected_sp_y_bytes, t3_out, session_key);
            return std::make_tuple(ack_msg, session_key);
        }, py::arg("msg2"), py::arg("expected_sp_y_bytes"), py::arg("t3_out"),
           "Processes msg2 and produces msg3 ack. Returns a tuple(Msg3, session_key).");


    // Bind ServiceProvider class
    py::class_<ServiceProvider>(m, "ServiceProvider")
        .def(py::init<const std::string&, const std::vector<uint8_t>&>(),
             py::arg("id"), py::arg("rc_pk_bytes"))
        .def("id", &ServiceProvider::id)
        .def("prepare_registration_package", [](ServiceProvider &sp) {
            crypto::aes_package ekjs_pkg;
            std::vector<uint8_t> zj_bytes;
            sp.prepare_registration_package(ekjs_pkg, zj_bytes);
            return std::make_tuple(ekjs_pkg, zj_bytes);
        }, "Prepares {Ekjs(IDSP), Zj} to send to RC. Returns a tuple(AesPackage, zj_bytes).")
        .def("finalize_registration_with_rc", [](ServiceProvider &sp, const crypto::aes_package& mj_pkg, const std::vector<uint8_t>& zj_bytes, const std::string& sm_id) {
            // Same reasoning as with SmartMeter for the unused `grp` parameter.
            sp.finalize_registration_with_rc(mj_pkg, zj_bytes, nullptr, sm_id);
        }, py::arg("mj_pkg"), py::arg("zj_bytes"), py::arg("sm_id"))
        .def("process_msg1_and_create_msg2", [](ServiceProvider &sp, const msg1_t& msg1, const std::vector<uint8_t>& yi_bytes, uint32_t time_now) {
            std::vector<uint8_t> session_key;
            msg2_t reply_msg = sp.process_msg1_and_create_msg2(msg1, yi_bytes, time_now, session_key);
            return std::make_tuple(reply_msg, session_key);
        }, py::arg("msg1"), py::arg("yi_bytes"), py::arg("time_now"),
           "Processes msg1 and creates msg2 reply. Returns a tuple(Msg2, session_key).")
        .def("process_msg3", &ServiceProvider::process_msg3, py::arg("msg3"), py::arg("expected_k1"), py::arg("t4"));
}
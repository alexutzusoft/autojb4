#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "ps4_crypto.hpp"
#include "ps4_protocol/ddp.hpp"
#include "ps4_protocol/macro.hpp"
#include "ps4_protocol/packets.hpp"

namespace ps4_net {

struct DiscoveredPs4 {
    bool found = false;
    std::string ip;
    ps4::DdpMessage info;
};

enum class SessionResult {
    Ok,
    ConnectFailed,
    HandshakeFailed,
    PinNeeded,
    NoLocalAccount,
    PasscodeNeeded,
    AuthFailed,
    CommandFailed,
    Timeout,
};

/** Poll UDP 987 (unicast if target_ip non-empty, else broadcast) for PS4 status. */
DiscoveredPs4 poll_ps4_status(std::string_view target_ip, uint32_t timeout_ms = 400);

/** Send UDP 987 WAKEUP and LAUNCH prep packets before connecting to TCP 997. */
bool send_wake_and_launch(std::string_view ps4_ip, std::string_view user_credential);

/**
 * Listen on UDP 987 emulating a PS4 in standby so the official PS4 Second Screen
 * mobile app sends a WAKEUP containing user-credential.
 */
bool run_mim_capture(
    std::string_view host_name,
    std::string_view system_version,
    uint32_t timeout_ms,
    const std::function<bool()>& should_cancel,
    std::string& out_credential);

/** Manages a single encrypted TCP 997 Second Screen session. */
class Ps4Session {
public:
    Ps4Session() = default;
    ~Ps4Session();

    Ps4Session(const Ps4Session&) = delete;
    Ps4Session& operator=(const Ps4Session&) = delete;

    /** Connect to TCP 997, complete RSA/AES handshake, and authenticate. */
    SessionResult connect_and_login(
        std::string_view ps4_ip,
        std::string_view user_credential,
        std::string_view pin_code,
        std::string_view pass_code,
        int32_t& out_login_code,
        bool system_companion = false);

    /** Launch a title (e.g. NPXS20102) via Boot (10) or Boot2 (36) and await result. */
    SessionResult start_title(
        std::string_view title_id,
        int32_t& out_boot_code,
        bool use_boot2 = false);

    /** Human-readable detail for the most recent socket/protocol failure. */
    const std::string& last_error() const { return last_error_; }

    /**
     * Service incoming ServerStatus heartbeats for delay_ms milliseconds.
     * Returns false if the socket disconnected or errored.
     */
    bool wait_and_service_heartbeats(
        uint32_t delay_ms,
        const std::function<bool()>& should_cancel = {});

    /** Send OPEN_RC -> steps -> CLOSE_RC respecting PS4 timing delays. */
    bool send_remote_sequence(
        const std::vector<ps4::RemoteStep>& steps,
        uint32_t key_delay_ms = 80);

    /** Send OPEN_RC -> PS -> KEY_OFF -> CLOSE_RC respecting PS4 timing delays. */
    bool send_ps_button_exit();

    /** Request PS4 standby over the active TCP session. */
    bool request_standby();

    /** Send Bye (if encrypted session is active) and close the socket. */
    void close();

private:
    bool send_raw(const uint8_t* data, size_t len);
    bool send_encrypted(const std::vector<uint8_t>& plain);
    bool recv_exact_raw(uint8_t* buf, size_t len, uint32_t timeout_ms);
    bool read_decrypted_packet(
        std::vector<uint8_t>& out_packet,
        uint32_t timeout_ms);
    bool wait_for_result(
        ps4::PacketType expected_type,
        int32_t& out_result,
        uint32_t timeout_ms);
    bool send_rc(ps4::RemoteOp op, uint32_t hold_ms = 0);

    int sock_ = -1;
    int64_t connect_time_ms_ = 0;
    bool encrypted_ = false;
    ps4_crypto::AesStreamSession aes_;
    std::vector<uint8_t> rx_plain_buf_;
    std::string last_error_;
};

}  // namespace ps4_net

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace ps4 {

enum class PacketType : uint32_t {
    Bye = 4,
    LoginResult = 7,
    Boot = 10,
    BootResult = 11,
    OskStart = 12,
    OskStartResult = 13,
    OskChangeString = 14,
    OskControl = 16,
    ServerStatus = 18,
    Status = 20,
    Standby = 26,
    StandbyResult = 27,
    RemoteControl = 28,
    Login = 30,
    Handshake = 32,
    Logout = 34,
    LogoutResult = 35,
    Boot2 = 36,
    BootResult2 = 37,
    ClientHello = 0x6f636370,
};

enum class RemoteOp : uint32_t {
    Up = 1,
    Down = 2,
    Right = 4,
    Left = 8,
    Enter = 16,
    Back = 32,
    Option = 64,
    Ps = 128,
    KeyOff = 256,
    Cancel = 512,
    OpenRc = 1024,
    CloseRc = 2048,
};

namespace login_result {
inline constexpr int32_t kOk = 0;
inline constexpr int32_t kPinNeeded = 20;
inline constexpr int32_t kNoLocalAccount = 21;
inline constexpr int32_t kPasscodeNeeded = 22;
inline constexpr int32_t kPinUnmatched = 23;
inline constexpr int32_t kPasscodeUnmatched = 24;
inline constexpr int32_t kLoginMgrBusy = 30;
}  // namespace login_result

namespace boot_result {
inline constexpr int32_t kOk = 0;
inline constexpr int32_t kNoSuchGame = 12;
}  // namespace boot_result

struct ServerHello {
    uint32_t version = 0;
    int32_t result = -1;
    uint32_t option = 0;
    std::array<uint8_t, 16> seed{};
};

/** Round a byte length up to the next 16-byte AES block boundary. */
constexpr size_t pad16_size(size_t len) {
    return len == 0 ? 0 : ((len + 15) / 16) * 16;
}

/** Read a little-endian uint32 from buf[offset..offset+4). */
uint32_t read_u32_le(const uint8_t* buf, size_t offset);

/** Read a little-endian int32 from buf[offset..offset+4). */
int32_t read_i32_le(const uint8_t* buf, size_t offset);

/** Build unencrypted ClientHello packet (28 bytes). */
std::vector<uint8_t> build_client_hello();

/** Parse unencrypted ServerHello packet (36 bytes). */
bool parse_server_hello(const uint8_t* data, size_t len, ServerHello& out);

/** Build unencrypted Handshake packet (280 bytes). */
std::vector<uint8_t> build_handshake(
    const uint8_t encrypted_key[256],
    const uint8_t seed[16]);

/** Build 16-byte-padded Login packet (384 bytes). */
std::vector<uint8_t> build_login(
    std::string_view user_credential,
    std::string_view app_label,
    std::string_view os_version,
    std::string_view model,
    std::string_view pin_code,
    std::string_view pass_code,
    uint32_t info_magic = 0x00000201);

/** Build 16-byte-padded Status / heartbeat ACK packet (16 bytes). */
std::vector<uint8_t> build_status(uint32_t status = 0);

/** Build 16-byte-padded Boot / startTitle packet (32 bytes). */
std::vector<uint8_t> build_boot(std::string_view title_id);

/** Build 16-byte-padded Boot2 / startTitle2 packet (112 bytes). */
std::vector<uint8_t> build_boot2(std::string_view title_id);

/** Build RemoteControl packet (16 bytes). */
std::vector<uint8_t> build_remote_control(RemoteOp op, uint32_t hold_time_ms = 0);

/** Build 16-byte-padded Standby packet (16 bytes). */
std::vector<uint8_t> build_standby();

/** Build 16-byte-padded Bye packet (16 bytes). */
std::vector<uint8_t> build_bye();

/** Parse the 8-byte header (length, type) of any decrypted packet. */
bool parse_packet_header(
    const uint8_t* data,
    size_t len,
    uint32_t& out_length,
    uint32_t& out_type);

/** Parse a standard 12-byte result packet (length, type, int32 result). */
bool parse_result_packet(
    const uint8_t* data,
    size_t len,
    uint32_t& out_type,
    int32_t& out_result);

}  // namespace ps4

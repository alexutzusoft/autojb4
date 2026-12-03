#include "ps4_protocol/packets.hpp"

#include <algorithm>
#include <cstring>

namespace ps4 {
namespace {

constexpr uint32_t kClientHelloVersion = 0x00020000;

void write_u32_le(std::vector<uint8_t>& buf, size_t offset, uint32_t value) {
    buf[offset + 0] = static_cast<uint8_t>(value & 0xFF);
    buf[offset + 1] = static_cast<uint8_t>((value >> 8) & 0xFF);
    buf[offset + 2] = static_cast<uint8_t>((value >> 16) & 0xFF);
    buf[offset + 3] = static_cast<uint8_t>((value >> 24) & 0xFF);
}

void write_padded_str(
    std::vector<uint8_t>& buf,
    size_t offset,
    size_t field_len,
    std::string_view text) {
    const size_t n = std::min(text.size(), field_len);
    if (n > 0) {
        std::memcpy(buf.data() + offset, text.data(), n);
    }
}

std::vector<uint8_t> init_packet(uint32_t declared_len, PacketType type) {
    std::vector<uint8_t> buf(pad16_size(declared_len), 0);
    // ClientHello (28) and Handshake (280) are sent unencrypted with exact lengths.
    if (type == PacketType::ClientHello || type == PacketType::Handshake) {
        buf.resize(declared_len, 0);
    }
    write_u32_le(buf, 0, declared_len);
    write_u32_le(buf, 4, static_cast<uint32_t>(type));
    return buf;
}

}  // namespace

uint32_t read_u32_le(const uint8_t* buf, size_t offset) {
    return static_cast<uint32_t>(buf[offset + 0]) |
           (static_cast<uint32_t>(buf[offset + 1]) << 8) |
           (static_cast<uint32_t>(buf[offset + 2]) << 16) |
           (static_cast<uint32_t>(buf[offset + 3]) << 24);
}

int32_t read_i32_le(const uint8_t* buf, size_t offset) {
    return static_cast<int32_t>(read_u32_le(buf, offset));
}

std::vector<uint8_t> build_client_hello() {
    auto buf = init_packet(28, PacketType::ClientHello);
    write_u32_le(buf, 8, kClientHelloVersion);
    return buf;
}

bool parse_server_hello(const uint8_t* data, size_t len, ServerHello& out) {
    if (data == nullptr || len < 36) {
        return false;
    }
    const uint32_t type = read_u32_le(data, 4);
    if (type != static_cast<uint32_t>(PacketType::ClientHello)) {
        return false;
    }
    out.version = read_u32_le(data, 8);
    out.result = read_i32_le(data, 12);
    out.option = read_u32_le(data, 16);
    std::memcpy(out.seed.data(), data + 20, out.seed.size());
    return true;
}

std::vector<uint8_t> build_handshake(
    const uint8_t encrypted_key[256],
    const uint8_t seed[16]) {
    auto buf = init_packet(280, PacketType::Handshake);
    std::memcpy(buf.data() + 8, encrypted_key, 256);
    std::memcpy(buf.data() + 264, seed, 16);
    return buf;
}

std::vector<uint8_t> build_login(
    std::string_view user_credential,
    std::string_view app_label,
    std::string_view os_version,
    std::string_view model,
    std::string_view pin_code,
    std::string_view pass_code,
    uint32_t info_magic) {
    auto buf = init_packet(384, PacketType::Login);
    write_padded_str(buf, 8, 4, pass_code);
    write_u32_le(buf, 12, info_magic);
    write_padded_str(buf, 16, 64, user_credential);
    write_padded_str(buf, 80, 256, app_label);
    write_padded_str(buf, 336, 16, os_version);
    write_padded_str(buf, 352, 16, model);
    write_padded_str(buf, 368, 16, pin_code);
    return buf;
}

std::vector<uint8_t> build_status(uint32_t status) {
    auto buf = init_packet(12, PacketType::Status);
    write_u32_le(buf, 8, status);
    return buf;
}

std::vector<uint8_t> build_boot(std::string_view title_id) {
    auto buf = init_packet(24, PacketType::Boot);
    write_padded_str(buf, 8, 16, title_id);
    return buf;
}

std::vector<uint8_t> build_boot2(std::string_view title_id) {
    auto buf = init_packet(108, PacketType::Boot2);
    write_padded_str(buf, 92, 16, title_id);
    return buf;
}

std::vector<uint8_t> build_remote_control(RemoteOp op, uint32_t hold_time_ms) {
    auto buf = init_packet(16, PacketType::RemoteControl);
    write_u32_le(buf, 8, static_cast<uint32_t>(op));
    write_u32_le(buf, 12, hold_time_ms);
    return buf;
}

std::vector<uint8_t> build_standby() {
    return init_packet(8, PacketType::Standby);
}

std::vector<uint8_t> build_bye() {
    return init_packet(8, PacketType::Bye);
}

bool parse_packet_header(
    const uint8_t* data,
    size_t len,
    uint32_t& out_length,
    uint32_t& out_type) {
    if (data == nullptr || len < 8) {
        return false;
    }
    out_length = read_u32_le(data, 0);
    out_type = read_u32_le(data, 4);
    return true;
}

bool parse_result_packet(
    const uint8_t* data,
    size_t len,
    uint32_t& out_type,
    int32_t& out_result) {
    uint32_t declared_len = 0;
    if (!parse_packet_header(data, len, declared_len, out_type) || len < 12) {
        return false;
    }
    out_result = read_i32_le(data, 8);
    return true;
}

}  // namespace ps4

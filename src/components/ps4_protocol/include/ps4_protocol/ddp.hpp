#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace ps4 {

inline constexpr uint16_t kDdpPort = 987;
inline constexpr uint16_t kTcpPort = 997;
inline constexpr const char* kDdpVersion = "00020020";
inline constexpr const char* kBrowserTitleId = "NPXS20102";

enum class DdpKind {
    Unknown,
    Search,
    Wakeup,
    Launch,
    DeviceResponse,
};

struct DdpMessage {
    DdpKind kind = DdpKind::Unknown;
    int status_code = 0;
    std::string status_text;
    std::string host_id;
    std::string host_name;
    std::string host_type;
    uint16_t host_request_port = kTcpPort;
    std::string system_version;
    std::string running_app_titleid;
    std::string running_app_name;
    std::string user_credential;
    std::string discovery_version;
};

/** Build a UDP 987 SRCH discovery packet. */
std::string build_srch_message();

/** Build a UDP 987 WAKEUP packet carrying the 64-char hex user-credential. */
std::string build_wake_message(std::string_view user_credential);

/** Build a UDP 987 LAUNCH packet carrying the 64-char hex user-credential. */
std::string build_launch_message(std::string_view user_credential);

/** Build a dummy PS4 620 Server Standby response for MiM credential capture. */
std::string build_dummy_standby_response(
    std::string_view host_id,
    std::string_view host_name,
    std::string_view system_version);

/** Parse an incoming UDP 987 DDP request or response payload. */
DdpMessage parse_ddp_message(std::string_view raw);

}  // namespace ps4

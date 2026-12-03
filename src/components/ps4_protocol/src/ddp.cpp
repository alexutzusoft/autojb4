#include "ps4_protocol/ddp.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>

namespace ps4 {
namespace {

std::string trim(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\r')) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r')) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

std::string to_lower(std::string_view sv) {
    std::string out(sv);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

std::string build_ddp_command(std::string_view verb, std::string_view user_credential) {
    std::string msg;
    msg.reserve(192);
    msg.append(verb);
    msg.append(" * HTTP/1.1\n");
    if (!user_credential.empty()) {
        msg.append("user-credential:");
        msg.append(user_credential);
        msg.append("\nclient-type:a\nauth-type:C\n");
    }
    msg.append("device-discovery-protocol-version:");
    msg.append(kDdpVersion);
    msg.append("\n");
    return msg;
}

}  // namespace

std::string build_srch_message() {
    return build_ddp_command("SRCH", {});
}

std::string build_wake_message(std::string_view user_credential) {
    return build_ddp_command("WAKEUP", user_credential);
}

std::string build_launch_message(std::string_view user_credential) {
    return build_ddp_command("LAUNCH", user_credential);
}

std::string build_dummy_standby_response(
    std::string_view host_id,
    std::string_view host_name,
    std::string_view system_version) {
    std::string msg;
    msg.reserve(256);
    msg.append("HTTP/1.1 620 Server Standby\n");
    msg.append("host-id:");
    msg.append(host_id);
    msg.append("\nhost-type:PS4\nhost-name:");
    msg.append(host_name);
    msg.append("\nhost-request-port:997\n");
    if (!system_version.empty()) {
        msg.append("system-version:");
        msg.append(system_version);
        msg.push_back('\n');
    }
    msg.append("device-discovery-protocol-version:");
    msg.append(kDdpVersion);
    msg.push_back('\n');
    return msg;
}

DdpMessage parse_ddp_message(std::string_view raw) {
    DdpMessage msg;
    size_t pos = 0;
    bool first_line = true;

    while (pos < raw.size()) {
        const size_t nl = raw.find('\n', pos);
        const std::string_view line_view = (nl == std::string_view::npos)
                                               ? raw.substr(pos)
                                               : raw.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? raw.size() : nl + 1;

        const std::string line = trim(line_view);
        if (line.empty()) {
            continue;
        }

        if (first_line) {
            first_line = false;
            if (line.rfind("HTTP/1.1 ", 0) == 0) {
                msg.kind = DdpKind::DeviceResponse;
                const std::string rest = line.substr(9);
                const size_t sp = rest.find(' ');
                if (sp != std::string::npos) {
                    msg.status_code = std::atoi(rest.substr(0, sp).c_str());
                    msg.status_text = trim(rest.substr(sp + 1));
                } else {
                    msg.status_code = std::atoi(rest.c_str());
                }
            } else if (line.rfind("SRCH ", 0) == 0 || line == "SRCH") {
                msg.kind = DdpKind::Search;
            } else if (line.rfind("WAKEUP ", 0) == 0 || line == "WAKEUP") {
                msg.kind = DdpKind::Wakeup;
            } else if (line.rfind("LAUNCH ", 0) == 0 || line == "LAUNCH") {
                msg.kind = DdpKind::Launch;
            }
            continue;
        }

        const size_t colon = line.find(':');
        if (colon == std::string::npos) {
            continue;
        }
        const std::string key = to_lower(line.substr(0, colon));
        const std::string val = trim(line.substr(colon + 1));

        if (key == "host-id") {
            msg.host_id = val;
        } else if (key == "host-name") {
            msg.host_name = val;
        } else if (key == "host-type") {
            msg.host_type = val;
        } else if (key == "host-request-port") {
            const int port = std::atoi(val.c_str());
            if (port > 0 && port <= 65535) {
                msg.host_request_port = static_cast<uint16_t>(port);
            }
        } else if (key == "system-version") {
            msg.system_version = val;
        } else if (key == "running-app-titleid") {
            msg.running_app_titleid = val;
        } else if (key == "running-app-name") {
            msg.running_app_name = val;
        } else if (key == "user-credential") {
            msg.user_credential = val;
        } else if (key == "device-discovery-protocol-version") {
            msg.discovery_version = val;
        }
    }

    return msg;
}

}  // namespace ps4

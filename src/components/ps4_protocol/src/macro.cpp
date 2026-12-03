#include "ps4_protocol/macro.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <string>

namespace ps4 {
namespace {

std::string normalize(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    std::string out(sv.substr(start, end - start));
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool parse_positive_uint(const std::string& s, uint32_t& out) {
    if (s.empty()) {
        return false;
    }
    for (char c : s) {
        if (!std::isdigit(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    out = static_cast<uint32_t>(std::strtoul(s.c_str(), nullptr, 10));
    return true;
}

}  // namespace

bool parse_remote_op(std::string_view name, RemoteOp& out_op) {
    const std::string key = normalize(name);
    if (key == "up") { out_op = RemoteOp::Up; return true; }
    if (key == "down") { out_op = RemoteOp::Down; return true; }
    if (key == "right") { out_op = RemoteOp::Right; return true; }
    if (key == "left") { out_op = RemoteOp::Left; return true; }
    if (key == "enter" || key == "x" || key == "cross") { out_op = RemoteOp::Enter; return true; }
    if (key == "back" || key == "o" || key == "circle") { out_op = RemoteOp::Back; return true; }
    if (key == "option" || key == "options") { out_op = RemoteOp::Option; return true; }
    if (key == "ps") { out_op = RemoteOp::Ps; return true; }
    if (key == "cancel") { out_op = RemoteOp::Cancel; return true; }
    return false;
}

bool parse_remote_macro(std::string_view spec, std::vector<RemoteStep>& out_steps) {
    out_steps.clear();
    size_t pos = 0;

    while (pos <= spec.size()) {
        const size_t comma = spec.find(',', pos);
        const std::string_view raw_tok = (comma == std::string_view::npos)
                                             ? spec.substr(pos)
                                             : spec.substr(pos, comma - pos);
        const std::string tok = normalize(raw_tok);
        if (tok.empty()) {
            out_steps.clear();
            return false;
        }

        if (tok.rfind("wait:", 0) == 0) {
            uint32_t ms = 0;
            if (!parse_positive_uint(tok.substr(5), ms) || ms < 50 || ms > 10000) {
                out_steps.clear();
                return false;
            }
            RemoteStep step{};
            step.is_wait = true;
            step.wait_ms = ms;
            out_steps.push_back(step);
        } else {
            const size_t star = tok.find('*');
            std::string op_name = tok;
            uint32_t count = 1;
            if (star != std::string::npos) {
                op_name = tok.substr(0, star);
                if (!parse_positive_uint(tok.substr(star + 1), count) || count == 0 || count > 30) {
                    out_steps.clear();
                    return false;
                }
            }
            RemoteOp op{};
            if (!parse_remote_op(op_name, op)) {
                out_steps.clear();
                return false;
            }
            for (uint32_t i = 0; i < count; ++i) {
                RemoteStep step{};
                step.is_wait = false;
                step.op = op;
                out_steps.push_back(step);
            }
        }

        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }

    return !out_steps.empty();
}

RemoteStepTiming compute_remote_step_timing(
    RemoteOp op,
    bool is_initial_up,
    uint32_t key_delay_ms) {
    if (op == RemoteOp::Ps) {
        return {500, std::max<uint32_t>(1000, key_delay_ms)};
    }
    if (is_initial_up && op == RemoteOp::Up) {
        return {80, std::max<uint32_t>(200, key_delay_ms)};
    }
    return {50, key_delay_ms};
}

}  // namespace ps4

#include "ps4_protocol/dns_codec.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace ps4 {
namespace {

uint16_t read_u16_be(const uint8_t* p, size_t off) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[off]) << 8) | p[off + 1]);
}

void write_u16_be(std::vector<uint8_t>& buf, size_t off, uint16_t val) {
    buf[off + 0] = static_cast<uint8_t>((val >> 8) & 0xFF);
    buf[off + 1] = static_cast<uint8_t>(val & 0xFF);
}

void write_u32_be(std::vector<uint8_t>& buf, size_t off, uint32_t val) {
    buf[off + 0] = static_cast<uint8_t>((val >> 24) & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((val >> 16) & 0xFF);
    buf[off + 2] = static_cast<uint8_t>((val >> 8) & 0xFF);
    buf[off + 3] = static_cast<uint8_t>(val & 0xFF);
}

std::string to_lower_trimmed(std::string_view sv) {
    size_t s = 0;
    while (s < sv.size() && std::isspace(static_cast<unsigned char>(sv[s]))) ++s;
    size_t e = sv.size();
    while (e > s && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    std::string out(sv.substr(s, e - s));
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool match_exact_or_sub(std::string_view qname, std::string_view pattern) {
    if (pattern.empty() || qname.size() < pattern.size()) {
        return false;
    }
    if (qname == pattern) {
        return true;
    }
    if (qname.size() == pattern.size()) {
        return false;
    }
    const size_t prefix_len = qname.size() - pattern.size();
    return qname[prefix_len - 1] == '.' && qname.substr(prefix_len) == pattern;
}

constexpr const char* kSonyBlockedSuffixes[] = {
    "update.playstation.net",
    "dl.playstation.net",
    "ena.net.playstation.net",
    "post.net.playstation.net",
    "telemetry.api.playstation.com",
    "asm.np.community.playstation.net",
    "ps4updptl.llnwd.net",
    "playstation.net.akamaized.net",
};

}  // namespace

bool parse_dns_query(const uint8_t* data, size_t len, DnsQuery& out) {
    if (data == nullptr || len < 17) {
        return false;
    }
    out.tx_id = read_u16_be(data, 0);
    out.flags = read_u16_be(data, 2);
    // QR must be 0 (query) and QDCOUNT >= 1
    if ((out.flags & 0x8000u) != 0 || read_u16_be(data, 4) == 0) {
        return false;
    }

    size_t off = 12;
    out.qname.clear();
    while (off < len) {
        const uint8_t label_len = data[off++];
        if (label_len == 0) {
            break;
        }
        // Reject compressed labels in queries to keep parser bounded.
        if ((label_len & 0xC0u) != 0 || off + label_len > len || out.qname.size() + label_len > 253) {
            return false;
        }
        if (!out.qname.empty()) {
            out.qname.push_back('.');
        }
        for (uint8_t i = 0; i < label_len; ++i) {
            const char c = static_cast<char>(std::tolower(data[off + i]));
            out.qname.push_back(c);
        }
        off += label_len;
    }

    if (off + 4 > len || out.qname.empty()) {
        return false;
    }
    out.qtype = read_u16_be(data, off);
    out.qclass = read_u16_be(data, off + 2);
    out.question_end = off + 4;
    return true;
}

bool dns_domain_matches(std::string_view qname, std::string_view domain_list) {
    const std::string lower_q = to_lower_trimmed(qname);
    size_t pos = 0;
    while (pos < domain_list.size()) {
        const size_t comma = domain_list.find(',', pos);
        const std::string_view item = (comma == std::string_view::npos)
                                          ? domain_list.substr(pos)
                                          : domain_list.substr(pos, comma - pos);
        const std::string pat = to_lower_trimmed(item);
        if (match_exact_or_sub(lower_q, pat)) {
            return true;
        }
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }
    return false;
}

bool is_sony_blocklist_domain(std::string_view qname) {
    const std::string lower_q = to_lower_trimmed(qname);
    for (const char* suffix : kSonyBlockedSuffixes) {
        if (match_exact_or_sub(lower_q, suffix)) {
            return true;
        }
    }
    return false;
}

DnsSignal parse_autojb4_signal_domain(std::string_view qname) {
    const std::string lower_q = to_lower_trimmed(qname);
    if (lower_q == "autojb4-start.playstation.net" || lower_q == "autojb4-start.playstation.com") {
        return DnsSignal::Start;
    }
    if (lower_q == "autojb4-done.playstation.net" || lower_q == "autojb4-done.playstation.com") {
        return DnsSignal::Done;
    }
    if (lower_q == "autojb4-fail.playstation.net" || lower_q == "autojb4-fail.playstation.com") {
        return DnsSignal::Fail;
    }
    return DnsSignal::None;
}

bool is_ipv4_literal(std::string_view target) {
    const std::string trimmed = to_lower_trimmed(target);
    if (trimmed.empty()) {
        return false;
    }
    int octets = 0;
    size_t i = 0;
    while (i < trimmed.size()) {
        if (octets >= 4 || !std::isdigit(static_cast<unsigned char>(trimmed[i]))) {
            return false;
        }
        int val = 0;
        int digits = 0;
        while (i < trimmed.size() && std::isdigit(static_cast<unsigned char>(trimmed[i]))) {
            val = val * 10 + (trimmed[i] - '0');
            if (++digits > 3 || val > 255) {
                return false;
            }
            ++i;
        }
        ++octets;
        if (i < trimmed.size()) {
            if (trimmed[i] != '.' || octets == 4) {
                return false;
            }
            ++i;
            if (i == trimmed.size()) {
                return false;
            }
        }
    }
    return octets == 4;
}

std::string build_redirect_url(std::string_view target) {
    size_t s = 0;
    while (s < target.size() && std::isspace(static_cast<unsigned char>(target[s]))) ++s;
    size_t e = target.size();
    while (e > s && std::isspace(static_cast<unsigned char>(target[e - 1]))) --e;
    if (s == e) {
        return {};
    }
    std::string trimmed(target.substr(s, e - s));
    std::string prefix = to_lower_trimmed(std::string_view(trimmed).substr(0, 8));
    if (prefix.rfind("http://", 0) == 0 || prefix.rfind("https://", 0) == 0) {
        return trimmed;
    }
    std::string out = "https://" + trimmed;
    if (trimmed.find('/') == std::string::npos) {
        out.push_back('/');
    }
    return out;
}

std::vector<uint8_t> build_dns_a_response(
    const uint8_t* query_pkt,
    size_t query_len,
    const DnsQuery& q,
    const uint8_t ipv4_bytes[4],
    uint32_t ttl_sec) {
    if (query_pkt == nullptr || q.question_end > query_len) {
        return {};
    }
    std::vector<uint8_t> out(q.question_end + 16, 0);
    std::memcpy(out.data(), query_pkt, q.question_end);

    // Flags: QR=1, RD copied, RA=1, RCODE=0
    const uint16_t rd = q.flags & 0x0100u;
    write_u16_be(out, 2, static_cast<uint16_t>(0x8080u | rd));
    write_u16_be(out, 4, 1);  // QDCOUNT
    write_u16_be(out, 6, 1);  // ANCOUNT
    write_u16_be(out, 8, 0);  // NSCOUNT
    write_u16_be(out, 10, 0); // ARCOUNT

    const size_t ans = q.question_end;
    write_u16_be(out, ans + 0, 0xC00Cu);  // Name pointer to offset 12
    write_u16_be(out, ans + 2, kDnsTypeA);
    write_u16_be(out, ans + 4, kDnsClassIn);
    write_u32_be(out, ans + 6, ttl_sec);
    write_u16_be(out, ans + 10, 4);       // RDLENGTH
    std::memcpy(out.data() + ans + 12, ipv4_bytes, 4);
    return out;
}

std::vector<uint8_t> build_dns_empty_response(
    const uint8_t* query_pkt,
    size_t query_len,
    const DnsQuery& q,
    uint8_t rcode) {
    if (query_pkt == nullptr || q.question_end > query_len) {
        return {};
    }
    std::vector<uint8_t> out(q.question_end, 0);
    std::memcpy(out.data(), query_pkt, q.question_end);

    const uint16_t rd = q.flags & 0x0100u;
    write_u16_be(out, 2, static_cast<uint16_t>(0x8080u | rd | (rcode & 0x0Fu)));
    write_u16_be(out, 4, 1);  // QDCOUNT
    write_u16_be(out, 6, 0);  // ANCOUNT
    write_u16_be(out, 8, 0);  // NSCOUNT
    write_u16_be(out, 10, 0); // ARCOUNT
    return out;
}

}  // namespace ps4

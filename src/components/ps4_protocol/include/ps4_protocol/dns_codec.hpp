#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ps4 {

inline constexpr uint16_t kDnsPort = 53;
inline constexpr uint16_t kDnsTypeA = 1;
inline constexpr uint16_t kDnsTypeAaaa = 28;
inline constexpr uint16_t kDnsClassIn = 1;

struct DnsQuery {
    uint16_t tx_id = 0;
    uint16_t flags = 0;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    size_t question_end = 0;  // Byte offset right after QTYPE + QCLASS
    std::string qname;        // Lowercase dot-separated domain name
};

/** Parse a standard single-question UDP DNS query packet. */
bool parse_dns_query(const uint8_t* data, size_t len, DnsQuery& out);

/**
 * Check if qname matches any comma-separated domain pattern in list
 * (exact match or subdomain match, case-insensitive).
 */
bool dns_domain_matches(std::string_view qname, std::string_view domain_list);

/** Check if qname belongs to Sony update/telemetry blocklist domains. */
bool is_sony_blocklist_domain(std::string_view qname);

enum class DnsSignal {
    None,
    Start,
    Done,
    Fail,
};

/** Parse AutoJB4 browser-to-ESP32 DNS handshake signal domain (e.g. autojb4-done.playstation.net). */
DnsSignal parse_autojb4_signal_domain(std::string_view qname);

/** Return true if target is a valid dotted-quad IPv4 literal (after trimming). */
bool is_ipv4_literal(std::string_view target);

/**
 * Normalize a redirect target (domain, URL, or IP) into an HTTP(S) redirect URL.
 * Returns empty string if target is blank.
 */
std::string build_redirect_url(std::string_view target);

/** Build a DNS A-record response (TTL 60s) pointing to ipv4_be (4 bytes network order). */
std::vector<uint8_t> build_dns_a_response(
    const uint8_t* query_pkt,
    size_t query_len,
    const DnsQuery& q,
    const uint8_t ipv4_bytes[4],
    uint32_t ttl_sec = 60);

/** Build an empty DNS response with the specified RCODE (0=NODATA, 3=NXDOMAIN). */
std::vector<uint8_t> build_dns_empty_response(
    const uint8_t* query_pkt,
    size_t query_len,
    const DnsQuery& q,
    uint8_t rcode);

}  // namespace ps4

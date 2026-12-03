#include "dns_server.hpp"

#include <cerrno>
#include <cstring>

#include "esp_log.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "ps4_protocol/dns_codec.hpp"

namespace {

constexpr const char* kTag = "dns_server";

bool forward_to_upstream(
    const char* upstream_ip,
    const uint8_t* query,
    size_t query_len,
    uint8_t* out_rsp,
    size_t out_cap,
    int& out_len) {
    in_addr addr{};
    if (upstream_ip == nullptr || upstream_ip[0] == '\0' || inet_aton(upstream_ip, &addr) == 0) {
        return false;
    }

    const int sock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        return false;
    }

    struct timeval tv{};
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    lwip_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(ps4::kDnsPort);
    dest.sin_addr = addr;

    const int sent = lwip_sendto(
        sock, query, query_len, 0, reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    if (sent < 0) {
        lwip_close(sock);
        return false;
    }

    out_len = lwip_recvfrom(sock, out_rsp, out_cap, 0, nullptr, nullptr);
    lwip_close(sock);
    return out_len > 0;
}

}  // namespace

DnsServer::DnsServer(AutoJbFsm& fsm, WifiManager& wifi) : fsm_(fsm), wifi_(wifi) {
    mutex_ = xSemaphoreCreateMutex();
}

bool DnsServer::start() {
    return xTaskCreate(&DnsServer::task_entry, "dns_server", 4096, this, 4, nullptr) == pdPASS;
}

DnsStats DnsServer::get_stats() const {
    xSemaphoreTake(mutex_, portMAX_DELAY);
    DnsStats copy = stats_;
    xSemaphoreGive(mutex_);
    return copy;
}

void DnsServer::task_entry(void* arg) {
    static_cast<DnsServer*>(arg)->run_loop();
}

void DnsServer::handle_packet(
    int sock,
    const uint8_t* data,
    size_t len,
    const void* client_addr,
    int addr_len) {
    ps4::DnsQuery q;
    if (!ps4::parse_dns_query(data, len, q)) {
        return;
    }

    const ps4::DnsSignal dns_sig = ps4::parse_autojb4_signal_domain(q.qname);
    if (dns_sig != ps4::DnsSignal::None) {
        if (dns_sig == ps4::DnsSignal::Start) {
            fsm_.notify_payload_signal(PayloadSignal::Start);
        } else if (dns_sig == ps4::DnsSignal::Done) {
            fsm_.notify_payload_signal(PayloadSignal::Done);
        } else if (dns_sig == ps4::DnsSignal::Fail) {
            fsm_.notify_payload_signal(PayloadSignal::Fail);
        }
        const auto nxd = ps4::build_dns_empty_response(data, len, q, 3);
        if (!nxd.empty()) {
            lwip_sendto(
                sock,
                nxd.data(),
                nxd.size(),
                0,
                static_cast<const sockaddr*>(client_addr),
                static_cast<socklen_t>(addr_len));
        }
        xSemaphoreTake(mutex_, portMAX_DELAY);
        ++stats_.total;
        stats_.last_domain = q.qname;
        xSemaphoreGive(mutex_);
        ESP_LOGI(kTag, "Handshake DNS signal: %s", q.qname.c_str());
        return;
    }

    const AutoJbConfig cfg = fsm_.get_config();

    enum class Action { Redirect, Block, Forward, Fail };
    Action action = Action::Fail;
    std::vector<uint8_t> reply;

    const std::string redir_url = ps4::build_redirect_url(cfg.dns_redirect_ip);
    const bool has_redirect = !redir_url.empty() && !cfg.dns_redirect_domain.empty();

    if (has_redirect && ps4::dns_domain_matches(q.qname, cfg.dns_redirect_domain)) {
        action = Action::Redirect;
        in_addr redir_addr{};
        const std::string target_ip = ps4::is_ipv4_literal(cfg.dns_redirect_ip)
                                          ? cfg.dns_redirect_ip
                                          : wifi_.ip_address();
        if (q.qtype == ps4::kDnsTypeA && inet_aton(target_ip.c_str(), &redir_addr) != 0) {
            uint8_t ip_bytes[4]{};
            std::memcpy(ip_bytes, &redir_addr.s_addr, 4);
            reply = ps4::build_dns_a_response(data, len, q, ip_bytes, 60);
        } else {
            reply = ps4::build_dns_empty_response(data, len, q, 0);
        }
    } else if (cfg.dns_block_sony && ps4::is_sony_blocklist_domain(q.qname)) {
        action = Action::Block;
        reply = ps4::build_dns_empty_response(data, len, q, 3);
    } else {
        std::string upstream = cfg.dns_upstream;
        if (upstream.empty()) {
            upstream = wifi_.dhcp_dns_address();
        }
        if (upstream.empty()) {
            upstream = "1.1.1.1";
        }
        uint8_t up_buf[512]{};
        int up_len = 0;
        if (forward_to_upstream(upstream.c_str(), data, len, up_buf, sizeof(up_buf), up_len)) {
            action = Action::Forward;
            reply.assign(up_buf, up_buf + up_len);
        } else {
            action = Action::Fail;
            reply = ps4::build_dns_empty_response(data, len, q, 2);  // SERVFAIL
            ESP_LOGW(kTag, "Upstream DNS %s timeout/fail for %s", upstream.c_str(), q.qname.c_str());
        }
    }

    if (!reply.empty()) {
        lwip_sendto(
            sock,
            reply.data(),
            reply.size(),
            0,
            static_cast<const sockaddr*>(client_addr),
            static_cast<socklen_t>(addr_len));
    }

    xSemaphoreTake(mutex_, portMAX_DELAY);
    ++stats_.total;
    stats_.last_domain = q.qname;
    if (action == Action::Redirect) ++stats_.redirected;
    else if (action == Action::Block) ++stats_.blocked;
    else if (action == Action::Forward) ++stats_.forwarded;
    xSemaphoreGive(mutex_);

    const char* action_str = "SERVFAIL";
    if (action == Action::Redirect) action_str = "REDIRECT";
    else if (action == Action::Block) action_str = "BLOCK";
    else if (action == Action::Forward) action_str = "FORWARD";
    ESP_LOGI(kTag, "DNS %s (qtype=%u) -> %s",
             q.qname.c_str(),
             static_cast<unsigned>(q.qtype),
             action_str);
}

void DnsServer::run_loop() {
    int sock = -1;

    while (true) {
        const AutoJbConfig cfg = fsm_.get_config();
        const bool want_running = cfg.dns_enabled && (wifi_.is_sta_connected() || wifi_.is_ap_mode());

        if (!want_running) {
            if (sock >= 0) {
                lwip_close(sock);
                sock = -1;
            }
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }

        if (sock < 0) {
            sock = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (sock < 0) {
                vTaskDelay(pdMS_TO_TICKS(1000));
                continue;
            }
            int reuse = 1;
            lwip_setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
            struct timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = 500000;
            lwip_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            sockaddr_in bind_addr{};
            bind_addr.sin_family = AF_INET;
            bind_addr.sin_port = htons(ps4::kDnsPort);
            bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
            if (lwip_bind(sock, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
                ESP_LOGE(kTag, "Bind UDP 53 failed: %d", errno);
                lwip_close(sock);
                sock = -1;
                vTaskDelay(pdMS_TO_TICKS(2000));
                continue;
            }
            ESP_LOGI(kTag, "UDP 53 DNS server listening");
        }

        uint8_t rx[512]{};
        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        const int n = lwip_recvfrom(
            sock, rx, sizeof(rx), 0, reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n > 0) {
            handle_packet(sock, rx, static_cast<size_t>(n), &from, static_cast<int>(from_len));
        }
    }
}

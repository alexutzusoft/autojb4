#include "wifi_manager.hpp"

#include <algorithm>
#include <cstring>

#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "lwip/ip4_addr.h"
#include "sdkconfig.h"

namespace {

constexpr const char* kTag = "wifi_mgr";
constexpr int kMaxStaRetries = 5;
constexpr EventBits_t kBitStaConnected = BIT0;
constexpr EventBits_t kBitStaFailed = BIT1;

}  // namespace

void WifiManager::event_handler(
    void* arg,
    esp_event_base_t base,
    int32_t event_id,
    void* event_data) {
    auto* self = static_cast<WifiManager*>(arg);
    if (base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        self->sta_connected_.store(false);
        if (!self->ap_mode_.load() && self->retry_count_ < kMaxStaRetries) {
            ++self->retry_count_;
            ESP_LOGW(kTag, "STA disconnected, retry %d/%d", self->retry_count_, kMaxStaRetries);
            esp_wifi_connect();
        } else {
            xEventGroupSetBits(self->events_, kBitStaFailed);
        }
    } else if (base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        const auto* ev = static_cast<ip_event_got_ip_t*>(event_data);
        esp_ip4addr_ntoa(&ev->ip_info.ip, self->ip_str_, sizeof(self->ip_str_));
        esp_netif_dns_info_t dns_info{};
        if (self->sta_netif_ != nullptr &&
            esp_netif_get_dns_info(self->sta_netif_, ESP_NETIF_DNS_MAIN, &dns_info) == ESP_OK &&
            dns_info.ip.type == ESP_IPADDR_TYPE_V4 && dns_info.ip.u_addr.ip4.addr != 0) {
            esp_ip4addr_ntoa(&dns_info.ip.u_addr.ip4, self->dns_str_, sizeof(self->dns_str_));
        } else if (ev->ip_info.gw.addr != 0) {
            esp_ip4addr_ntoa(&ev->ip_info.gw, self->dns_str_, sizeof(self->dns_str_));
        }
        self->retry_count_ = 0;
        self->sta_connected_.store(true);
        self->ap_mode_.store(false);
        ESP_LOGI(kTag, "STA connected, IP: %s, DNS: %s", self->ip_str_, self->dns_str_);
        xEventGroupSetBits(self->events_, kBitStaConnected);
    }
}

bool WifiManager::start(std::string_view ssid, std::string_view password, bool force_softap) {
    events_ = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    sta_netif_ = esp_netif_create_default_wifi_sta();
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &WifiManager::event_handler, this, nullptr));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, &WifiManager::event_handler, this, nullptr));

    if (force_softap || ssid.empty()) {
        configure_softap();
        return true;
    }

    configure_sta(ssid, password);

    const EventBits_t bits = xEventGroupWaitBits(
        events_,
        kBitStaConnected | kBitStaFailed,
        pdFALSE,
        pdFALSE,
        pdMS_TO_TICKS(15000));

    if ((bits & kBitStaConnected) != 0) {
        return true;
    }

    ESP_LOGW(kTag, "STA connection failed; falling back to SoftAP");
    configure_softap();
    return true;
}

void WifiManager::configure_sta(std::string_view ssid, std::string_view password) {
    ap_mode_.store(false);
    sta_connected_.store(false);
    retry_count_ = 0;
    xEventGroupClearBits(events_, kBitStaConnected | kBitStaFailed);

    wifi_config_t sta_cfg{};
    const size_t ssid_len = std::min(ssid.size(), sizeof(sta_cfg.sta.ssid) - 1);
    std::memcpy(sta_cfg.sta.ssid, ssid.data(), ssid_len);
    const size_t pass_len = std::min(password.size(), sizeof(sta_cfg.sta.password) - 1);
    std::memcpy(sta_cfg.sta.password, password.data(), pass_len);
    sta_cfg.sta.threshold.authmode = password.empty() ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    ESP_ERROR_CHECK(esp_wifi_start());
}

void WifiManager::configure_softap() {
    sta_connected_.store(false);
    ap_mode_.store(true);
    std::strncpy(ip_str_, "192.168.4.1", sizeof(ip_str_));

    wifi_config_t ap_cfg{};
    const std::string_view ap_ssid = CONFIG_AUTOJB4_SOFTAP_SSID;
    const std::string_view ap_pass = CONFIG_AUTOJB4_SOFTAP_PASS;
    std::memcpy(ap_cfg.ap.ssid, ap_ssid.data(), std::min(ap_ssid.size(), sizeof(ap_cfg.ap.ssid) - 1));
    ap_cfg.ap.ssid_len = static_cast<uint8_t>(std::min(ap_ssid.size(), sizeof(ap_cfg.ap.ssid) - 1));
    ap_cfg.ap.max_connection = 4;
    ap_cfg.ap.channel = 6;

    if (ap_pass.size() >= 8) {
        std::memcpy(ap_cfg.ap.password, ap_pass.data(), std::min(ap_pass.size(), sizeof(ap_cfg.ap.password) - 1));
        ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
    } else {
        ap_cfg.ap.authmode = WIFI_AUTH_OPEN;
    }

    esp_wifi_stop();
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(kTag, "SoftAP active: SSID='%s' IP=192.168.4.1", CONFIG_AUTOJB4_SOFTAP_SSID);
}

void WifiManager::switch_to_softap() {
    configure_softap();
}

std::string WifiManager::ip_address() const {
    return std::string(ip_str_);
}

std::string WifiManager::dhcp_dns_address() const {
    return std::string(dns_str_);
}

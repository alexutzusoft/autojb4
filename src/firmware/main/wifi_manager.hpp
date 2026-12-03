#pragma once

#include <atomic>
#include <string>
#include <string_view>

#include "esp_event.h"
#include "esp_netif.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

/** Manages ESP32 STA Wi-Fi connection with automatic SoftAP setup fallback. */
class WifiManager {
public:
    WifiManager() = default;

    /** Initialize netif, event loop, Wi-Fi driver, and start STA or SoftAP. */
    bool start(std::string_view ssid, std::string_view password, bool force_softap = false);

    /** Switch to SoftAP configuration mode immediately. */
    void switch_to_softap();

    bool is_sta_connected() const { return sta_connected_.load(); }
    bool is_ap_mode() const { return ap_mode_.load(); }
    std::string ip_address() const;
    std::string dhcp_dns_address() const;

private:
    static void event_handler(
        void* arg,
        esp_event_base_t base,
        int32_t event_id,
        void* event_data);

    void configure_softap();
    void configure_sta(std::string_view ssid, std::string_view password);

    esp_netif_t* sta_netif_ = nullptr;
    EventGroupHandle_t events_ = nullptr;
    std::atomic<bool> sta_connected_{false};
    std::atomic<bool> ap_mode_{false};
    int retry_count_ = 0;
    char ip_str_[16] = "0.0.0.0";
    char dns_str_[16] = "";
};

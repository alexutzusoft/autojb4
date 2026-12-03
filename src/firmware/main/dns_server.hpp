#pragma once

#include <cstdint>
#include <string>

#include "autojb_fsm.hpp"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "wifi_manager.hpp"

struct DnsStats {
    uint32_t total = 0;
    uint32_t redirected = 0;
    uint32_t blocked = 0;
    uint32_t forwarded = 0;
    std::string last_domain;
};

/** Configurable UDP 53 DNS redirector + forwarder with Sony update blocklist. */
class DnsServer {
public:
    DnsServer(AutoJbFsm& fsm, WifiManager& wifi);

    /** Start the background UDP 53 DNS task. */
    bool start();

    /** Snapshot live DNS query counters. */
    DnsStats get_stats() const;

private:
    static void task_entry(void* arg);
    void run_loop();
    void handle_packet(int sock, const uint8_t* data, size_t len, const void* client_addr, int addr_len);

    AutoJbFsm& fsm_;
    WifiManager& wifi_;
    mutable SemaphoreHandle_t mutex_ = nullptr;
    DnsStats stats_;
};

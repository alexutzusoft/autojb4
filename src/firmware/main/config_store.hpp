#pragma once

#include <cstdint>
#include <string>

struct AutoJbConfig {
    std::string wifi_ssid;
    std::string wifi_pass;
    std::string ps4_ip;           // Empty = UDP broadcast discovery
    std::string user_credential;  // 64 lowercase hex chars
    std::string pass_code;        // Optional 4-digit PS4 login passcode
    std::string title_id;         // Default NPXS20102
    std::string launch_mode;      // "users_guide" or "start_title"
    std::string rc_macro;         // Comma-separated RemoteControl macro
    uint32_t rc_key_delay_ms = 80;
    uint32_t exploit_delay_ms = 10000;
    uint32_t poll_interval_ms = 250;
    bool auto_trigger = true;
    bool boot_transition_only = true;
    bool use_boot2 = false;
    bool system_companion = true;
    bool press_ps_after_delay = false;
    bool wait_for_handshake = true;
    bool paired = false;
    bool dns_enabled = true;
    std::string dns_redirect_domain;  // Empty = "manuals.playstation.net"
    std::string dns_redirect_ip;      // Empty = disabled (forwards upstream)
    std::string dns_upstream;         // Default "62.210.38.117"; empty = router DHCP DNS
    bool dns_block_sony = true;
};

/** NVS persistence wrapper for AutoJB4 configuration. */
class ConfigStore {
public:
    /** Load configuration from NVS, applying Kconfig defaults for missing keys. */
    bool load(AutoJbConfig& out);

    /** Persist the full configuration struct to NVS. */
    bool save(const AutoJbConfig& cfg);

    /** Update only the paired flag in NVS. */
    bool set_paired(bool paired);
};

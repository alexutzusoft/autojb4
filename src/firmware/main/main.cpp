#include "autojb_fsm.hpp"
#include "config_store.hpp"
#include "dns_server.hpp"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "ps4_crypto.hpp"
#include "sdkconfig.h"
#include "version.hpp"
#include "web_server.hpp"
#include "wifi_manager.hpp"

namespace {

constexpr const char* kTag = "autojb4_main";

void init_nvs() {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

void init_boot_button() {
    gpio_config_t io{};
    io.pin_bit_mask = (1ULL << CONFIG_AUTOJB4_BOOT_BTN_GPIO);
    io.mode = GPIO_MODE_INPUT;
    io.pull_up_en = GPIO_PULLUP_ENABLE;
    gpio_config(&io);
}

}  // namespace

extern "C" void app_main(void) {
    ESP_LOGI(kTag, "AutoJB4 v%s starting", AUTOJB4_VERSION);
    init_nvs();
    ps4_crypto::init();
    init_boot_button();

    static ConfigStore store;
    AutoJbConfig cfg;
    store.load(cfg);

    const bool boot_held_at_startup =
        (gpio_get_level(static_cast<gpio_num_t>(CONFIG_AUTOJB4_BOOT_BTN_GPIO)) == 0);

    static WifiManager wifi;
    wifi.start(cfg.wifi_ssid, cfg.wifi_pass, boot_held_at_startup);

    static AutoJbFsm fsm(store, wifi);
    fsm.start();

    static DnsServer dns(fsm, wifi);
    dns.start();

    static WebServer web(fsm, wifi, dns);
    web.start();

    ESP_LOGI(kTag, "AutoJB4 running (IP: %s)", wifi.ip_address().c_str());

    // Poll BOOT button: short press triggers launch, >3s hold enables SoftAP setup.
    int64_t press_start_ms = 0;
    bool handled_long = false;
    while (true) {
        const bool pressed =
            (gpio_get_level(static_cast<gpio_num_t>(CONFIG_AUTOJB4_BOOT_BTN_GPIO)) == 0);
        const int64_t now = esp_timer_get_time() / 1000;

        if (pressed) {
            if (press_start_ms == 0) {
                press_start_ms = now;
                handled_long = false;
            } else if (!handled_long && (now - press_start_ms) >= 3000) {
                handled_long = true;
                ESP_LOGW(kTag, "BOOT held >3s: switching to SoftAP setup mode");
                wifi.switch_to_softap();
            }
        } else if (press_start_ms != 0) {
            if (!handled_long && (now - press_start_ms) >= 50) {
                ESP_LOGI(kTag, "BOOT short press: triggering browser launch");
                fsm.trigger_now();
            }
            press_start_ms = 0;
            handled_long = false;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

idf_component_register(
    SRCS
        "main.cpp"
        "config_store.cpp"
        "ps4_crypto.cpp"
        "ps4_client.cpp"
        "wifi_manager.cpp"
        "web_server.cpp"
        "autojb_fsm.cpp"
        "dns_server.cpp"
    INCLUDE_DIRS "."
    REQUIRES
        ps4_protocol
        nvs_flash
        esp_wifi
        esp_netif
        esp_event
        esp_http_server
        esp_https_server
        mbedtls
        lwip
        esp_driver_gpio
        esp_timer
)

target_compile_features(${COMPONENT_LIB} PRIVATE cxx_std_17)

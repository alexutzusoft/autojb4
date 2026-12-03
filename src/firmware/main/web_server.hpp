#pragma once

#include "autojb_fsm.hpp"
#include "dns_server.hpp"
#include "esp_http_server.h"
#include "wifi_manager.hpp"

/** Embedded HTTP dashboard and JSON control API for AutoJB4. */
class WebServer {
public:
    WebServer(AutoJbFsm& fsm, WifiManager& wifi, DnsServer& dns);

    /** Start HTTP server on TCP port 80. */
    bool start();

private:
    static esp_err_t handle_index(httpd_req_t* req);
    static esp_err_t handle_wildcard(httpd_req_t* req);
    static esp_err_t handle_handshake(httpd_req_t* req);
    static esp_err_t handle_https_redirect(httpd_req_t* req);
    static esp_err_t handle_status(httpd_req_t* req);
    static esp_err_t handle_config(httpd_req_t* req);
    static esp_err_t handle_pair(httpd_req_t* req);
    static esp_err_t handle_mim_start(httpd_req_t* req);
    static esp_err_t handle_mim_stop(httpd_req_t* req);
    static esp_err_t handle_trigger(httpd_req_t* req);
    static esp_err_t handle_standby(httpd_req_t* req);
    static esp_err_t handle_key(httpd_req_t* req);
    static esp_err_t handle_reboot(httpd_req_t* req);

    AutoJbFsm& fsm_;
    WifiManager& wifi_;
    DnsServer& dns_;
    httpd_handle_t server_ = nullptr;
    httpd_handle_t https_server_ = nullptr;
};

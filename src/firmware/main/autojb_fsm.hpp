#pragma once

#include <atomic>
#include <string>
#include <string_view>

#include "config_store.hpp"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "wifi_manager.hpp"

enum class FsmState {
    Unconfigured,
    IdlePolling,
    RunningSequence,
    PairingPinNeeded,
    MimListening,
    SessionLatched,
    Error,
};

enum class PayloadSignal {
    None,
    Start,
    Done,
    Fail,
};

struct AutoJbStatus {
    FsmState state = FsmState::Unconfigured;
    std::string state_name;
    std::string message;
    std::string ps4_ip;
    std::string ps4_name;
    int ps4_status_code = 0;
    std::string running_app_titleid;
    std::string system_version;
    bool session_latched = false;
    bool paired = false;
    bool has_credential = false;
};

/** FreeRTOS state machine driving PS4 UDP polling, MiM capture, and TCP launch. */
class AutoJbFsm {
public:
    AutoJbFsm(ConfigStore& store, WifiManager& wifi);

    /** Start the background FSM task. */
    bool start();

    /** Snapshot current FSM status and PS4 state safely. */
    AutoJbStatus get_status() const;

    /** Read current active configuration safely. */
    AutoJbConfig get_config() const;

    /** Update and persist configuration, reloading FSM state. */
    bool update_config(const AutoJbConfig& new_cfg);

    /** Trigger browser launch + PS exit immediately. */
    void trigger_now();

    /** Submit 8-digit pairing PIN shown on the PS4 screen. */
    void submit_pin(std::string_view pin);

    /** Start UDP 987 MiM credential capture for 60 seconds. */
    void start_mim();

    /** Cancel an active MiM capture. */
    void stop_mim();

    /** Send PS4 Standby command over TCP 997. */
    void request_standby();

    /** Send a single live RemoteControl button press (e.g. "up", "enter", "ps"). */
    void send_key(std::string_view key_name);

    /** Notify the FSM of a browser-side Entry4 lifecycle signal (Start/Done/Fail). */
    void notify_payload_signal(PayloadSignal sig);

private:
    enum class CmdType {
        TriggerNow,
        SubmitPin,
        StartMim,
        StopMim,
        Standby,
        SendKey,
        ReloadConfig,
    };

    struct Command {
        CmdType type;
        char payload[24];
    };

    static void task_entry(void* arg);
    void run_loop();
    void enqueue(CmdType type, std::string_view payload = {});
    std::string resolve_ps4_ip(const AutoJbConfig& c);
    void execute_pair_only(std::string_view pin_code);
    void execute_launch_sequence(std::string_view pin_code, bool manual);
    void execute_mim();
    void execute_standby();
    void execute_send_key(std::string_view key_name);
    void set_state(FsmState state, std::string_view message);
    void set_latched(bool latched);

    ConfigStore& store_;
    WifiManager& wifi_;
    mutable SemaphoreHandle_t mutex_ = nullptr;
    QueueHandle_t cmd_queue_ = nullptr;
    std::atomic<bool> cancel_mim_{false};

    AutoJbConfig cfg_;
    AutoJbStatus status_;
    int missed_polls_ = 0;
    int64_t last_awake_ms_ = 0;
    bool initial_poll_done_ = false;
    bool waiting_for_handshake_ = false;
    PayloadSignal payload_signal_ = PayloadSignal::None;
};

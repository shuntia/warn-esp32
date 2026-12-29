/* #include = paste another file's declarations here. C has no modules; these
 * are the SDK "crates" this file depends on. The linker wires up the bodies. */
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>                 // malloc/free  (manual Box::new / drop)
#include <sys/types.h>
#include <time.h>
#include <string.h>                 // memcpy/memset/memcmp
#include <assert.h>
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/timers.h"
#include "freertos/message_buffer.h"
#include "nvs_flash.h"
#include "esp_random.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_now.h"
#include "esp_crc.h"
#include "esp_timer.h"             // esp_timer_get_time(): monotonic microseconds
#include "warn_proto.h"

#define CHANNEL 1
#define DEMO

static const uint8_t BROADCAST_MAC[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

// DEV PRIVATE KEY (signing seed): iA4eUerwWnx4iMHove04elX9Yu1kmX90ZBneQG0lXws=
// HEX: 880e1e51eaf05a7c7888c1e8bded387a55fd62ed64997f746419de406d255f0b
// The verifying key is DERIVED from this seed at boot (see app_main), so the
// two can never drift out of sync — do NOT hardcode a separate PUBKEY.

static const uint8_t PRIVKEY[WARN_KEY_LEN] = {0x88, 0x0e, 0x1e, 0x51, 0xea, 0xf0, 0x5a, 0x7c, 0x78, 0x88, 0xc1, 0xe8, 0xbd, 0xed, 0x38, 0x7a, 0x55, 0xfd, 0x62, 0xed, 0x64, 0x99, 0x7f, 0x74, 0x64, 0x19, 0xde, 0x40, 0x6d, 0x25, 0x5f, 0x0b};

// Filled in app_main via warn_verifying_key_from_seed(PRIVKEY, PUBKEY).
static uint8_t PUBKEY[WARN_KEY_LEN];

static const char *TAG = "warn_sender";

/* WiFi should start before using ESPNOW.
 * Pure boilerplate: bring the radio up WITHOUT joining a network. Every
 * ESP_ERROR_CHECK(x) is `x.unwrap()` — panic+reboot on error. */
static void example_wifi_init(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();   // struct literal of defaults
    ESP_ERROR_CHECK( esp_wifi_init(&cfg) );                // &cfg = borrow
    ESP_ERROR_CHECK( esp_wifi_set_storage(WIFI_STORAGE_RAM) );
    ESP_ERROR_CHECK( esp_wifi_set_mode(WIFI_MODE_AP) ); // STA or AP, picked in the header
    ESP_ERROR_CHECK( esp_wifi_start());
    ESP_ERROR_CHECK( esp_wifi_set_channel(CONFIG_ESPNOW_CHANNEL, WIFI_SECOND_CHAN_NONE));

/* #if = conditional COMPILATION. If the menuconfig option is off, the compiler
 * never even sees this line. Like #[cfg(feature = "long_range")]. */
#if CONFIG_ESPNOW_ENABLE_LONG_RANGE
    ESP_ERROR_CHECK( esp_wifi_set_protocol(ESPNOW_WIFI_IF, WIFI_PROTOCOL_11B|WIFI_PROTOCOL_11G|WIFI_PROTOCOL_11N|WIFI_PROTOCOL_LR) );
#endif
}


typedef struct {
    int     len;
    uint64_t recv_time;
    uint8_t data[];
} rx_packet_t;

typedef struct {
    uint64_t t0;
    uint64_t t1;
    uint64_t t1b;   // right after warn_alert_encode returns -> pure encode = t1b-t1
    uint64_t t2;
    uint64_t t8;
    bool valid;
} timings_t;

typedef struct {
    uint64_t t0;
    uint64_t t1;
    uint64_t t2;
    uint64_t t3;
    uint64_t t4;
    uint64_t t5;
    uint64_t t6;
    uint64_t t7;
    uint64_t t8;
} timings_full_t;

typedef struct {
    uint64_t t3;
    uint64_t t4;
    uint64_t t5;
    uint64_t t6;
    uint64_t t7;
    bool valid;
} timings_pong_t;

static timings_t timings[1000];

atomic_bool warmup_done = false;

atomic_bool all_done = false;

/* ── RX handoff: WiFi callback (producer) → one crypto worker (consumer). ──
 * SPSC message buffer — a single producer (the WiFi task, in on_recv) and a
 * single consumer (rx_worker). Each message is recv_time (8B) followed by the
 * raw packet bytes. Replaces malloc + xTaskCreate per packet: no heap churn,
 * no task create/destroy, and Ed25519 verify stays off the WiFi task (it needs
 * the deep stack the WiFi task doesn't have). */
#define RX_MB_BYTES 8192
#define RX_MSG_MAX  (sizeof(uint64_t) + ESP_NOW_MAX_DATA_LEN)
static MessageBufferHandle_t rx_mb;

/* ── Round-trip gate: exactly one event in flight, end to end. ──
 * real_sender_task arms tx_event_id, sends the alert, then blocks on rtt_done
 * until the matching pong round-trips back (rx_worker records t8 and signals)
 * or a timeout elapses. Strict single-in-flight end-to-end: at most one alert
 * is ever outstanding, so both t2 (TX complete, in on_send) and t8 (pong in)
 * are attributable to the awaited event by construction — no reliance on any
 * callback ordering the driver never promised, and no need to recover the id
 * from tx_info (which on this target doesn't even carry our payload). */
#define RTT_TIMEOUT_MS 1000
static SemaphoreHandle_t rtt_done;
static _Atomic uint32_t  tx_event_id;
static _Atomic bool      tx_armed;

/* The single crypto consumer. Blocks on the message buffer, verifies each pong,
 * and records t8 = when that pong was received back (captured in on_recv). */
static void rx_worker(void *arg)
{
    uint8_t msg[RX_MSG_MAX];
    for (;;) {
        size_t n = xMessageBufferReceive(rx_mb, msg, sizeof(msg), portMAX_DELAY);
        if (n < sizeof(uint64_t)) {
            continue;                    // runt; ignore
        }
        uint64_t recv_time;
        memcpy(&recv_time, msg, sizeof(uint64_t));
        const uint8_t *data = msg + sizeof(uint64_t);
        int len = (int)(n - sizeof(uint64_t));

        WarnAlertFields w;
        const uint8_t *tlv = NULL;
        size_t tlv_len = 0;
        if (warn_alert_decode_verify(data, len, PUBKEY, &w, &tlv, &tlv_len) != WarnStatus_Ok) {
            continue;
        }
#ifdef DEMO
        ESP_LOGI(TAG, "Progress: %u/1000 DONE", w.event_id+1);
#endif

        timings[w.event_id].t8 = recv_time;
        timings[w.event_id].valid = true;
        // Wake the sender only for the event it is currently awaiting, so a
        // duplicate or stale pong can't release the gate early.
        if (w.event_id == atomic_load(&tx_event_id)) {
            xSemaphoreGive(rtt_done);
        }
        if (w.event_id == 999) {
            atomic_store(&all_done, true);
        }
    }
}

static void on_recv(const esp_now_recv_info_t *recv_info, const uint8_t *recv_data, int recv_len)
{
    uint64_t recv_time = esp_timer_get_time();
    if (recv_len < 0 || recv_len > ESP_NOW_MAX_DATA_LEN) {
        return;                          // keep the stack framing buffer bounded
    }
    uint8_t msg[RX_MSG_MAX];
    memcpy(msg, &recv_time, sizeof(uint64_t));
    memcpy(msg + sizeof(uint64_t), recv_data, recv_len);
    // Non-blocking: never stall the WiFi task. A drop just leaves that event_id
    // marked invalid in the final dump.
    if (xMessageBufferSend(rx_mb, msg, sizeof(uint64_t) + recv_len, 0) == 0) {
        ESP_LOGW(TAG, "rx_mb full; dropped a pong");
    }
}

static void decode_warmup(void *arg)
{
    rx_packet_t *pkt = arg;          // this task owns this buffer
    WarnAlertFields w;
    const uint8_t *tlv = NULL;        // points back into pkt->data on success
    size_t tlv_len = 0;
    WarnStatus ws = warn_alert_decode_verify(pkt->data, pkt->len, PUBKEY, &w, &tlv, &tlv_len);
    if (ws != WarnStatus_Ok) {
        ESP_LOGE(TAG, "Warmup decode failed: %u", ws);
    } else {
        ESP_LOGI(TAG, "Warmup decode success: event_id=%u, tlv_len=%u", w.event_id, tlv_len);
    }
    if (w.event_id == UINT32_MAX) {
            atomic_store(&warmup_done, true);
    }
    free(pkt);                       // matches the malloc in on_recv
    vTaskDelete(NULL);
}

static void on_recv_warmup(const esp_now_recv_info_t *recv_info, const uint8_t *recv_data, int recv_len)
{
    uint64_t recv_time = esp_timer_get_time();
    rx_packet_t *pkt = malloc(sizeof(*pkt) + recv_len);
    pkt->len = recv_len;
    pkt->recv_time = recv_time;
    memcpy(pkt->data, recv_data, recv_len);
    xTaskCreate(decode_warmup, "decode", 16384, pkt, 5, NULL);
}

/* The send loop runs in its OWN task with a generous stack: warn_alert_encode
 * does an Ed25519 sign (ed25519-dalek + SHA-512), whose deep frames overflow
 * the small default main-task stack (CONFIG_ESP_MAIN_TASK_STACK_SIZE=3584).
 * A dedicated 16 KB stack isolates that need; once it runs, tune it down with
 * uxTaskGetStackHighWaterMark. */
static void real_sender_task(void *arg)
{
    uint8_t* buf = malloc(256);
    // Derive the signing key ONCE; warn_alert_encode re-derived it every call.
    WarnSigningKey *sk = warn_signing_key_new(&PRIVKEY[0]);
    if (sk == NULL) { ESP_LOGE(TAG, "warn_signing_key_new failed"); abort(); }
    for (uint32_t event_id = 0; event_id < 1000; event_id++) {
        timings[event_id].t0 = esp_timer_get_time();
        const WarnAlertFields w =  {
            0b1100000000000000, //flags
            time(NULL),
            event_id, //event_id
            0x0000, //seq
            10, 0x01,
            0x01,
            0x01,
            0x01,
            0x01,
            time(NULL)+3,
            time(NULL)+10,
            0x1234, //key_id
        };

        // Build the TLV payload (heap-backed builder, feature `libc-alloc`):
        // attach the hazard name as a string. Built fresh each tick and freed
        // below so there's a single owner and no leak.
        WarnTlvBuilder *tlv = warn_tlv_builder_new();
        static const char HAZARD[] = "Earthquake";
        warn_tlv_builder_hazard_name(tlv, HAZARD, sizeof(HAZARD) - 1);
        size_t tlv_len = 0;
        const uint8_t *tlv_bytes = warn_tlv_builder_bytes(tlv, &tlv_len);
        timings[event_id].t1 = esp_timer_get_time();
        size_t out_len=0;
        warn_alert_encode_with_key(&w, tlv_bytes, tlv_len, sk, buf, 256, &out_len);
        // t1b isolates crypto: t2 is stamped in on_send (TX complete), so t2-t1
        // is encode+send+airtime. t1b-t1 is pure encode; t2-t1b is the TX path.
        timings[event_id].t1b = esp_timer_get_time();
        warn_tlv_builder_free(tlv);

        // Claim THIS event as the awaited one, THEN clear any stale round-trip
        // signal (a late pong from a previous event can't match once claimed).
        atomic_store(&tx_event_id, event_id);
        atomic_store(&tx_armed, true);
        xSemaphoreTake(rtt_done, 0);

        esp_err_t err = esp_now_send(BROADCAST_MAC, buf, out_len);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "esp_now_send failed: %s", esp_err_to_name(err));
            atomic_store(&tx_armed, false);     // fail → advance immediately
            continue;
        }
        // Advance only once the pong for THIS event round-trips back (rx_worker
        // recorded t8 and signalled) or we time out waiting.
        if (xSemaphoreTake(rtt_done, pdMS_TO_TICKS(RTT_TIMEOUT_MS)) != pdTRUE) {
            atomic_store(&tx_armed, false);     // timeout → disarm, ignore late cb
        }
    }
    warn_signing_key_free(sk);
    free(buf);
    vTaskDelete(NULL);
}

/* The send loop runs in its OWN task with a generous stack: warn_alert_encode
 * does an Ed25519 sign (ed25519-dalek + SHA-512), whose deep frames overflow
 * the small default main-task stack (CONFIG_ESP_MAIN_TASK_STACK_SIZE=3584).
 * A dedicated 16 KB stack isolates that need; once it runs, tune it down with
 * uxTaskGetStackHighWaterMark. */
static void sender_task_warmup(void *arg)
{
    uint32_t event_id = (uint32_t)(uintptr_t)arg;
    uint8_t* buf = malloc(256);
    const WarnAlertFields w =  {
        0b1100000000000000, //flags
        time(NULL),
        event_id, //event_id
        0x0000, //seq
        10, 0x01,
        0x01,
        0x01,
        0x01,
        0x01,
        time(NULL)+3,
        time(NULL)+10,
        0x1234
    };

    // Build the TLV payload (heap-backed builder, feature `libc-alloc`):
    // attach the hazard name as a string. Built fresh each tick and freed
    // below so there's a single owner and no leak.
    WarnTlvBuilder *tlv = warn_tlv_builder_new();
    static const char HAZARD[] = "Earthquake";
    warn_tlv_builder_hazard_name(tlv, HAZARD, sizeof(HAZARD) - 1);
    size_t tlv_len = 0;
    const uint8_t *tlv_bytes = warn_tlv_builder_bytes(tlv, &tlv_len);
    size_t out_len=0;
    warn_alert_encode(&w, tlv_bytes, tlv_len, &PRIVKEY[0], buf, 256, &out_len);
    warn_tlv_builder_free(tlv);

    ESP_LOGI(TAG, "Warmup send: event_id=%u, encoded_len=%u", event_id, out_len);
    ESP_ERROR_CHECK(esp_now_send(BROADCAST_MAC, buf, out_len));

    free(buf);
    vTaskDelete(NULL);
}

/* TX-complete callback (WiFi task context — keep it short). Records t2 only;
 * the send loop gates on the round-trip (rtt_done), not on this. Exactly one
 * event is in flight, so the armed event_id is unambiguously THIS frame.
 * atomic_exchange consumes the arm once, so a late callback arriving after a
 * round-trip timeout can't write t2 to the wrong slot. */
static void on_send(const esp_now_send_info_t *tx_info, esp_now_send_status_t status)
{
    uint64_t now = esp_timer_get_time();
    if (status != ESP_OK) {
        ESP_LOGE(TAG, "Send failed: status=%d", status);
    } else if (atomic_exchange(&tx_armed, false)) {
        timings[atomic_load(&tx_event_id)].t2 = now;
    }
}

/* THE ENTRY POINT. Called once at boot, returns void, must not "finish" the
 * meaningful work — here it spawns the worker task and returns, and the task
 * keeps the show running. */
void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());

    WarnStatus key_st = warn_verifying_key_from_seed(PRIVKEY, PUBKEY);
    if (key_st != WarnStatus_Ok) {
        ESP_LOGE(TAG, "failed to derive verifying key: %d", key_st);
        abort();
    }

    ESP_ERROR_CHECK(esp_netif_init());                 // init the netif layer
    ESP_ERROR_CHECK(esp_event_loop_create_default());  // event loop WiFi needs
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT(); // a struct literal w/ sane defaults
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));              // `&cfg` = borrow the config
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM)); // don't persist WiFi cfg to flash
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA)); // station mode (vs access-point)
    ESP_ERROR_CHECK(esp_wifi_start());                 // power on the radio
    ESP_ERROR_CHECK(esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE));

    /* ── Start ESP-NOW and subscribe to incoming packets. ── */
    ESP_ERROR_CHECK(esp_now_init());
    ESP_ERROR_CHECK(esp_now_register_recv_cb(on_recv_warmup)); // hand the SDK our fn pointer

    esp_now_peer_info_t peer = {
        .peer_addr = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, // broadcast
        .channel = CHANNEL,
        .encrypt = false,
        .ifidx = WIFI_IF_STA
    };

    esp_now_add_peer(&peer);

    ESP_LOGI(TAG, "Starting warmup phase...");

#ifdef DEMO
    ESP_LOGW(TAG, "WARNING: SKIPPING WARMUP PHASE FOR DEMO PURPOSES ONLY");
#endif
#ifndef DEMO
    // warm up the sender task and its stack.
    for (uint32_t i = UINT32_MAX-50; i != 0; ++i) {
        xTaskCreate(sender_task_warmup, "sender", 16384, (void*)(uintptr_t)i, 5, NULL);
        vTaskDelay(100 / portTICK_PERIOD_MS);
    }

    while(!atomic_load(&warmup_done)){
        vTaskDelay(100 / portTICK_PERIOD_MS);
    }
#endif
    ESP_LOGI(TAG, "Warmup complete. Starting real test...");

    vTaskDelay(1000 / portTICK_PERIOD_MS);

    // ── Real run: one crypto worker draining a message buffer, one sender
    //    task with strict single-in-flight TX (advance on completion / timeout
    //    / fail, never on a fixed delay). ──
    rx_mb    = xMessageBufferCreate(RX_MB_BYTES);
    rtt_done = xSemaphoreCreateBinary();
    if (rx_mb == NULL || rtt_done == NULL) {
        ESP_LOGE(TAG, "failed to allocate rx_mb/rtt_done");
        abort();
    }

    ESP_ERROR_CHECK(esp_now_register_send_cb(on_send)); // hand the SDK our fn pointer
    ESP_ERROR_CHECK(esp_now_register_recv_cb(on_recv)); // hand the SDK our fn pointer

    xTaskCreate(rx_worker, "rx_worker", 16384, NULL, 5, NULL);
    xTaskCreate(real_sender_task, "sender", 16384, NULL, 5, NULL);

    while (!atomic_load(&all_done)){
        vTaskDelay(100 / portTICK_PERIOD_MS);
    }

    uint32_t valid = 0;
    for (int i = 0; i < 1000; i++) {
        if (timings[i].valid) {
            valid++;
            ESP_LOGI(TAG, "event_id=%u, t0=%llu, t1=%llu, t1b=%llu, t2=%llu, t8=%llu",
                i, timings[i].t0, timings[i].t1, timings[i].t1b, timings[i].t2, timings[i].t8);
        } else {
            ESP_LOGI(TAG, "event_id=%u was invalid", i);
        }
        if ((i & 31) == 0) vTaskDelay(1);   // let IDLE0 run -> no task-wdt tear mid-print
    }

    ESP_LOGI(TAG, "%u/1000 valid", valid);
    ESP_LOGI(TAG,"All done!");
}

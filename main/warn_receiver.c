/* #include = paste another file's declarations here. C has no modules; these
 * are the SDK "crates" this file depends on. The linker wires up the bodies. */

// Ping pong packets back to the broadcast.

#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>                 // malloc/free  (manual Box::new / drop)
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

static const char *TAG = "warn_receiver";

// NOTE: KEEP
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

/* One received packet, owned by the decode task that processes it. The bytes
 * live in the flexible array right after the struct, so a single malloc/free
 * covers the whole thing — no shared globals, so two packets can't race. */
typedef struct {
    int     len;
    uint64_t recv_time;
    uint8_t data[];
} rx_packet_t;

typedef struct {
    uint64_t t3;
    uint64_t t4;
    uint64_t t5;
    uint64_t t6;
    uint64_t t7;
    bool valid;
} timings_t;

static timings_t timings[1000];

static atomic_bool warmup_done = false;

static atomic_bool all_done = false;

/* ── RX handoff: WiFi callback (producer) → one crypto worker (consumer). ──
 * SPSC message buffer — a single producer (the WiFi task, in on_recv) and a
 * single consumer (rx_worker). Each message is recv_time (8B) followed by the
 * raw packet bytes. Replaces malloc + xTaskCreate per packet: no heap churn,
 * no task create/destroy, and Ed25519 verify stays off the WiFi task. */
#define RX_MB_BYTES 8192
#define RX_MSG_MAX  (sizeof(uint64_t) + ESP_NOW_MAX_DATA_LEN)
static MessageBufferHandle_t rx_mb;

/* ── TX completion gate: exactly one pong in flight at a time. ──
 * rx_worker arms tx_event_id, pongs, then blocks on tx_done until on_send fires
 * (TX complete), a timeout elapses, or the send failed — "only send the next
 * after a timeout or fail". One worker processing one packet at a time means
 * single-in-flight is guaranteed, so t7 is attributable by construction. */
#define SEND_TIMEOUT_MS 100
static SemaphoreHandle_t tx_done;
static _Atomic uint32_t  tx_event_id;
static _Atomic bool      tx_armed;

/* The single crypto consumer. Verifies each alert off the WiFi task, records
 * the receiver-side timeline (t3..t6), pongs the bytes back, then waits for the
 * pong's TX-complete (t7) before pulling the next packet. */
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
        uint64_t start_decode = esp_timer_get_time();
        if (warn_alert_decode_verify(data, len, PUBKEY, &w, &tlv, &tlv_len) != WarnStatus_Ok) {
            continue;
        }
        timings[w.event_id].t3 = recv_time;
        timings[w.event_id].t4 = start_decode;
        timings[w.event_id].t5 = esp_timer_get_time();

        // Arm the completion gate for the pong, clearing any stale signal first.
        xSemaphoreTake(tx_done, 0);
        atomic_store(&tx_event_id, w.event_id);
        atomic_store(&tx_armed, true);

        esp_err_t err = esp_now_send(BROADCAST_MAC, data, len); // pong!
        timings[w.event_id].t6 = esp_timer_get_time();
        timings[w.event_id].valid = true;

        if (err != ESP_OK) {
            ESP_LOGE(TAG, "pong esp_now_send failed: %s", esp_err_to_name(err));
            atomic_store(&tx_armed, false);     // fail → next packet immediately
        } else if (xSemaphoreTake(tx_done, pdMS_TO_TICKS(SEND_TIMEOUT_MS)) != pdTRUE) {
            atomic_store(&tx_armed, false);     // timeout → disarm, ignore late cb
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
        ESP_LOGW(TAG, "rx_mb full; dropped a packet");
    }
}

static void decode_warmup(void *arg)
{
    rx_packet_t *pkt = arg;          // this task owns this buffer
    WarnAlertFields w;
    const uint8_t *tlv = NULL;        // points back into pkt->data on success
    size_t tlv_len = 0;
    warn_alert_decode_verify(pkt->data, pkt->len, PUBKEY, &w, &tlv, &tlv_len);
    // swallow the result. If the last packet fails... yolo!!!
    ESP_LOGI(TAG, "Received packet with event ID MAX%i", w.event_id);
    if (w.event_id == UINT32_MAX) {
            atomic_store(&warmup_done, true);
    }
    esp_now_send(BROADCAST_MAC, pkt->data, pkt->len); // pong!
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

/* TX-complete callback (WiFi task context — keep it short). Exactly one pong is
 * in flight because rx_worker gates on tx_done, so the armed event_id is
 * unambiguously THIS frame. atomic_exchange consumes the arm once, so a late
 * callback arriving after a timeout can't double-record. Always release tx_done
 * so the worker advances on success or TX failure alike. */
static void on_send(const esp_now_send_info_t *tx_info, esp_now_send_status_t status)
{
    uint64_t now = esp_timer_get_time();
    if (status != ESP_OK) {
        ESP_LOGE(TAG, "Send failed: status=%d", status);
    } else if (atomic_exchange(&tx_armed, false)) {
        timings[atomic_load(&tx_event_id)].t7 = now;
    }
    xSemaphoreGive(tx_done);
}

/* THE ENTRY POINT. Called once at boot, returns void, must not "finish" the
 * meaningful work — here it spawns the worker task and returns, and the task
 * keeps the show running. */
void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());

    // Derive the verifying key from the signing seed so sign/verify can't drift.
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
    // Both boards MUST be on the same channel to hear each other:
    ESP_ERROR_CHECK(esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE));

    /* ── Start ESP-NOW and subscribe to incoming packets. ── */
    ESP_ERROR_CHECK(esp_now_init());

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
    ESP_ERROR_CHECK(esp_now_register_recv_cb(on_recv_warmup)); // hand the SDK our fn pointer
    
    // warm up the pong task and its stack.
    while (!atomic_load(&warmup_done)) {
        vTaskDelay(100 / portTICK_PERIOD_MS);
    }
#endif

    ESP_LOGI(TAG, "Warmup complete. Starting real test...");

    // ── Real run: one crypto worker draining a message buffer; each pong is
    //    strictly single-in-flight (advance on completion / timeout / fail). ──
    rx_mb   = xMessageBufferCreate(RX_MB_BYTES);
    tx_done = xSemaphoreCreateBinary();
    if (rx_mb == NULL || tx_done == NULL) {
        ESP_LOGE(TAG, "failed to allocate rx_mb/tx_done");
        abort();
    }

    ESP_ERROR_CHECK(esp_now_register_send_cb(on_send)); // hand the SDK our fn pointer
    ESP_ERROR_CHECK(esp_now_register_recv_cb(on_recv)); // hand the SDK our fn pointer

    xTaskCreate(rx_worker, "rx_worker", 16384, NULL, 5, NULL);

    while (!atomic_load(&all_done)){
        vTaskDelay(100 / portTICK_PERIOD_MS);
    }

    for (int i = 0; i < 1000; i++) {
        if (timings[i].valid) {
            ESP_LOGI(TAG, "event_id=%u, t3=%llu, t4=%llu, t5=%llu, t6=%llu, t7=%llu",
                i, timings[i].t3, timings[i].t4, timings[i].t5, timings[i].t6, timings[i].t7);
        } else {
            ESP_LOGI(TAG, "event_id=%u was invalid", i);
        }
        if ((i & 31) == 0) vTaskDelay(1);   // let IDLE0 run -> no task-wdt tear mid-print
    }

    ESP_LOGI(TAG, "All done!");
}

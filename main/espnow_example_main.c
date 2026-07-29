/* ESPNOW Example

   This example code is in the Public Domain (or CC0 licensed, at your option.)

   Unless required by applicable law or agreed to in writing, this
   software is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
   CONDITIONS OF ANY KIND, either express or implied.
*/

/*
   This example shows how to use ESPNOW.
   Prepare two device, one for sending ESPNOW data and another for receiving
   ESPNOW data.

   ─── Rust reader's map of this file ──────────────────────────────────────
   Two IDENTICAL boards run this firmware. Neither knows the other's MAC at
   boot, so they go through a discovery dance:

     1. Both shout BROADCAST packets to discover each other.
     2. Each rolls a random `magic` number at boot. Once both have heard each
        other, the one with the BIGGER magic becomes the unicast sender. (The
        magic just breaks the symmetry between two identical boards — like
        flipping a coin neither can rig.)
     3. The winner switches to UNICAST (point-to-point) and sends `count` msgs.

   ARCHITECTURE: the classic embedded "callback -> queue -> worker" pattern.
       WiFi driver thread --(send_cb / recv_cb)--> [QUEUE] --> example_espnow_task
   The callbacks run on the WiFi driver's OS thread and must stay tiny, so they
   just copy an event onto a FreeRTOS queue (≈ mpsc::channel) and return. The
   worker task does all the real logic. In Rust the compiler would force you to
   wrap that shared queue in Arc<Mutex<…>>; in C it's a bare global and knowing
   it's concurrent is YOUR job.
   ──────────────────────────────────────────────────────────────────────────
*/

/* #include = paste another file's declarations here. C has no modules; these
 * are the SDK "crates" this file depends on. The linker wires up the bodies. */
#include <stdlib.h>                 // malloc/free  (manual Box::new / drop)
#include <time.h>
#include <string.h>                 // memcpy/memset/memcmp
#include <assert.h>
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/timers.h"
#include "nvs_flash.h"
#include "esp_random.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_now.h"
#include "esp_crc.h"
#include "espnow_example.h"          // OUR header: the types + #defines for this example

/* #define = compile-time text substitution (no type). Max ticks to wait when
 * pushing onto the queue before giving up. */
#define ESPNOW_MAXDELAY 512

/* `static` at file scope = private to this .c (internal linkage), NOT a
 * lifetime. TAG is this module's log prefix. */
static const char *TAG = "WARN_bench";

/* File-scope `static` globals = shared mutable state. The `s_` prefix is just
 * a convention meaning "static/module global". */
static QueueHandle_t s_example_espnow_queue = NULL;  // the callback->worker channel

// The all-FF broadcast MAC ("everybody"). [u8; 6].
static uint8_t s_example_broadcast_mac[ESP_NOW_ETH_ALEN] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
// One sequence counter per data type (broadcast, unicast). Indexed by buf->type.
static uint16_t s_example_espnow_seq[EXAMPLE_ESPNOW_DATA_MAX] = { 0, 0 };

/* Forward declaration: tells the compiler this function exists (its body is
 * lower in the file). C reads top-to-bottom, so you must declare before use.
 * Like writing the `fn` signature before the impl appears. */
static void example_espnow_deinit(example_espnow_send_param_t *send_param);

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
    ESP_ERROR_CHECK( esp_wifi_set_mode(ESPNOW_WIFI_MODE) ); // STA or AP, picked in the header
    ESP_ERROR_CHECK( esp_wifi_start());
    ESP_ERROR_CHECK( esp_wifi_set_channel(CONFIG_ESPNOW_CHANNEL, WIFI_SECOND_CHAN_NONE));

/* #if = conditional COMPILATION. If the menuconfig option is off, the compiler
 * never even sees this line. Like #[cfg(feature = "long_range")]. */
#if CONFIG_ESPNOW_ENABLE_LONG_RANGE
    ESP_ERROR_CHECK( esp_wifi_set_protocol(ESPNOW_WIFI_IF, WIFI_PROTOCOL_11B|WIFI_PROTOCOL_11G|WIFI_PROTOCOL_11N|WIFI_PROTOCOL_LR) );
#endif
}

/* ESPNOW sending or receiving callback function is called in WiFi task.
 * Users should not do lengthy operations from this task. Instead, post
 * necessary data to a queue and handle it from a lower priority task.
 *
 * SEND CALLBACK: the SDK calls this from the WiFi thread after each send
 * completes, telling us the destination and whether it succeeded. We just
 * package that into an event and push it onto the queue. */
static void example_espnow_send_cb(const esp_now_send_info_t *tx_info, esp_now_send_status_t status)
{
    example_espnow_event_t evt;                            // a tagged-union event (see header)
    example_espnow_event_send_cb_t *send_cb = &evt.info.send_cb; // &= take a pointer into evt

    if (tx_info == NULL) {                                 // C has no Option; NULL is the "None"
        ESP_LOGE(TAG, "Send cb arg error");
        return;
    }

    evt.id = EXAMPLE_ESPNOW_SEND_CB;                       // tag = "this is a send event"
    memcpy(send_cb->mac_addr, tx_info->des_addr, ESP_NOW_ETH_ALEN); // copy 6-byte MAC by value
    send_cb->status = status;
    // xQueueSend COPIES `evt` into the queue. ≈ tx.send(evt). pdTRUE is the "ok" sentinel.
    if (xQueueSend(s_example_espnow_queue, &evt, ESPNOW_MAXDELAY) != pdTRUE) {
        ESP_LOGW(TAG, "Send send queue fail");             // queue full -> drop it
    }
}

/* RECEIVE CALLBACK: called from the WiFi thread when a packet arrives. NOTE the
 * memory dance — this is the use-after-free trap Rust would forbid. */
static void example_espnow_recv_cb(const esp_now_recv_info_t *recv_info, const uint8_t *data, int len)
{
    example_espnow_event_t evt;
    example_espnow_event_recv_cb_t *recv_cb = &evt.info.recv_cb;
    uint8_t * mac_addr = recv_info->src_addr;              // who sent it
    uint8_t * des_addr = recv_info->des_addr;              // who it was addressed to

    if (mac_addr == NULL || data == NULL || len <= 0) {    // manual validation; no type safety
        ESP_LOGE(TAG, "Receive cb arg error");
        return;
    }

    // IS_BROADCAST_ADDR is a macro in the header: memcmp(addr, broadcast, 6) == 0.
    if (IS_BROADCAST_ADDR(des_addr)) {
        /* If added a peer with encryption before, the receive packets may be
         * encrypted as peer-to-peer message or unencrypted over the broadcast channel.
         * Users can check the destination address to distinguish it.
         */
        ESP_LOGD(TAG, "Receive broadcast ESPNOW data");    // LOGD = debug level (often compiled out)
    } else {
        ESP_LOGD(TAG, "Receive unicast ESPNOW data");
    }

    evt.id = EXAMPLE_ESPNOW_RECV_CB;
    memcpy(recv_cb->mac_addr, mac_addr, ESP_NOW_ETH_ALEN);
    /* `data` is only valid during THIS call — the SDK reuses/frees it after we
     * return. So we malloc our own copy to outlive the callback. This malloc is
     * a hand-rolled Box; the matching `free` happens LATER in the worker task
     * (search this file for "free(recv_cb->data)"). Miss that free => leak.
     * Free it twice => corruption. The compiler will not warn you. */
    recv_cb->data = malloc(len);
    if (recv_cb->data == NULL) {                           // malloc can fail on a tiny chip!
        ESP_LOGE(TAG, "Malloc receive data fail");
        return;
    }
    memcpy(recv_cb->data, data, len);
    recv_cb->data_len = len;
    if (xQueueSend(s_example_espnow_queue, &evt, ESPNOW_MAXDELAY) != pdTRUE) {
        ESP_LOGW(TAG, "Send receive queue fail");
        free(recv_cb->data);  // queue rejected it, so WE still own the box -> free it here
    }
    // If the send succeeded, ownership "moved" into the queue; the worker frees it.
}

/* Parse received ESPNOW data.
 * Takes the raw bytes and fills the out-params. Returns the packet `type`
 * (>=0) on a good CRC, or -1 on bad data. This is C's Result<u8, ()> idiom:
 * value-or-sentinel as the return, real outputs via pointer args. */
int example_espnow_data_parse(uint8_t *data, uint16_t data_len, uint8_t *state, uint16_t *seq, uint32_t *magic)
{
    // Reinterpret the byte blob as our struct. ≈ unsafe transmute / bytemuck cast.
    // Safe-ish only because the struct is #[repr(packed)] (see header).
    example_espnow_data_t *buf = (example_espnow_data_t *)data;
    uint16_t crc, crc_cal = 0;

    if (data_len < sizeof(example_espnow_data_t)) {        // bounds check by hand
        ESP_LOGE(TAG, "Receive ESPNOW data too short, len:%d", data_len);
        return -1;
    }

    // `*state = ...` writes THROUGH the pointer into the caller's variable (out-param).
    *state = buf->state;
    *seq = buf->seq_num;
    *magic = buf->magic;
    crc = buf->crc;
    /* CRC trick: the sender computed the checksum with this field zeroed, so we
     * must zero it too before recomputing, else the math won't match. You can't
     * checksum a field that contains its own checksum. */
    buf->crc = 0;
    crc_cal = esp_crc16_le(UINT16_MAX, (uint8_t const *)buf, data_len);

    if (crc_cal == crc) {       // integrity OK
        return buf->type;       // hand back BROADCAST(0) or UNICAST(1)
    }

    return -1;                  // corrupted
}

/* Prepare ESPNOW data to be sent.
 * Fills send_param->buffer in place with a valid packet. */
void example_espnow_data_prepare(example_espnow_send_param_t *send_param)
{
    example_espnow_data_t *buf = (example_espnow_data_t *)send_param->buffer; // view bytes as struct

    // assert = debug-only invariant check; aborts if false. The buffer must be
    // at least big enough for the header struct.
    assert(send_param->len >= sizeof(example_espnow_data_t));

    // `cond ? a : b` is the ternary operator = `if cond { a } else { b }`.
    buf->type = IS_BROADCAST_ADDR(send_param->dest_mac) ? EXAMPLE_ESPNOW_DATA_BROADCAST : EXAMPLE_ESPNOW_DATA_UNICAST;
    buf->state = send_param->state;
    buf->seq_num = s_example_espnow_seq[buf->type]++;  // read seq, THEN increment (post-increment)
    buf->crc = 0;                                      // zero before CRC (see parse)
    buf->magic = send_param->magic;
    /* Fill all remaining bytes after the data with random values.
     * Pointer math: buf->payload points just past the header; we fill the
     * leftover length with junk so packets are the configured size. */
    esp_fill_random(buf->payload, send_param->len - sizeof(example_espnow_data_t));
    buf->crc = esp_crc16_le(UINT16_MAX, (uint8_t const *)buf, send_param->len); // checksum the whole thing
}

/* THE WORKER TASK (its own OS thread). This is the brain. It blocks on the
 * queue, wakes on each event, and drives the broadcast->unicast state machine.
 * `void *pvParameter` is a type-erased pointer (≈ *mut ()) — C's way to pass
 * data into a thread, since there are no generics. We cast it back below. */
static void example_espnow_task(void *pvParameter)
{
    example_espnow_event_t evt;
    uint8_t recv_state = 0;       // out-params filled by data_parse each loop
    uint16_t recv_seq = 0;
    uint32_t recv_magic = 0;
    bool is_broadcast = false;
    int ret;

    vTaskDelay(5000 / portTICK_PERIOD_MS);   // sleep 5s so the peer board has time to boot
    ESP_LOGI(TAG, "Start sending broadcast data");

    /* Recover the typed pointer the spawner passed in (see xTaskCreate below). */
    example_espnow_send_param_t *send_param = (example_espnow_send_param_t *)pvParameter;
    // Kick off the very first broadcast. If even this fails, clean up and kill the task.
    if (esp_now_send(send_param->dest_mac, send_param->buffer, send_param->len) != ESP_OK) {
        ESP_LOGE(TAG, "Send error");
        example_espnow_deinit(send_param);
        vTaskDelete(NULL);        // NULL = "delete the currently running task" (thread exits)
    }

    /* Main loop: block forever waiting for the next event. portMAX_DELAY =
     * "wait indefinitely". ≈ `for evt in rx.iter()`. */
    while (xQueueReceive(s_example_espnow_queue, &evt, portMAX_DELAY) == pdTRUE) {
        switch (evt.id) {         // match on the event tag
            case EXAMPLE_ESPNOW_SEND_CB:   // a previous send just finished
            {
                example_espnow_event_send_cb_t *send_cb = &evt.info.send_cb; // read the union arm
                is_broadcast = IS_BROADCAST_ADDR(send_cb->mac_addr);

                ESP_LOGD(TAG, "Send data to "MACSTR", status1: %d", MAC2STR(send_cb->mac_addr), send_cb->status);

                // If we got a broadcast-send completion but we've stopped broadcasting, ignore.
                if (is_broadcast && (send_param->broadcast == false)) {
                    break;        // break = leave the switch (NOT the while loop)
                }

                if (!is_broadcast) {              // a unicast send completed
                    send_param->count--;
                    if (send_param->count == 0) { // sent all we were asked to
                        ESP_LOGI(TAG, "Send done");
                        example_espnow_deinit(send_param);
                        vTaskDelete(NULL);        // job done, kill self
                    }
                }

                /* Delay a while before sending the next data. (throttle) */
                if (send_param->delay > 0) {
                    vTaskDelay(send_param->delay/portTICK_PERIOD_MS);
                }

                ESP_LOGI(TAG, "send data to "MACSTR"", MAC2STR(send_cb->mac_addr));

                // Re-aim at the same dest and build a fresh packet, then send the next one.
                memcpy(send_param->dest_mac, send_cb->mac_addr, ESP_NOW_ETH_ALEN);
                example_espnow_data_prepare(send_param);

                /* Send the next data after the previous data is sent.
                 * This self-clocking chain (each send_cb triggers the next send)
                 * is what keeps traffic flowing without a busy loop. */
                if (esp_now_send(send_param->dest_mac, send_param->buffer, send_param->len) != ESP_OK) {
                    ESP_LOGE(TAG, "Send error");
                    example_espnow_deinit(send_param);
                    vTaskDelete(NULL);
                }
                break;
            }
            case EXAMPLE_ESPNOW_RECV_CB:   // a packet arrived
            {
                example_espnow_event_recv_cb_t *recv_cb = &evt.info.recv_cb;

                // Validate + unpack. ret = packet type, or -1 if corrupt.
                ret = example_espnow_data_parse(recv_cb->data, recv_cb->data_len, &recv_state, &recv_seq, &recv_magic);
                free(recv_cb->data);   // <-- the matching free for the malloc in recv_cb. Ownership ends here.

                if (ret == EXAMPLE_ESPNOW_DATA_BROADCAST) {
                    ESP_LOGI(TAG, "Receive %dth broadcast data from: "MACSTR", len: %d", recv_seq, MAC2STR(recv_cb->mac_addr), recv_cb->data_len);

                    /* If MAC address does not exist in peer list, add it to peer list.
                     * First time we hear a board, we must register it before we can
                     * ever unicast to it. */
                    if (esp_now_is_peer_exist(recv_cb->mac_addr) == false) {
                        esp_now_peer_info_t *peer = malloc(sizeof(esp_now_peer_info_t)); // Box::new
                        if (peer == NULL) {
                            ESP_LOGE(TAG, "Malloc peer information fail");
                            example_espnow_deinit(send_param);
                            vTaskDelete(NULL);
                        }
                        memset(peer, 0, sizeof(esp_now_peer_info_t)); // zero it = Default::default()
                        peer->channel = CONFIG_ESPNOW_CHANNEL;
                        peer->ifidx = ESPNOW_WIFI_IF;
                        peer->encrypt = true;                          // unicast here is encrypted
                        memcpy(peer->lmk, CONFIG_ESPNOW_LMK, ESP_NOW_KEY_LEN); // per-peer key
                        memcpy(peer->peer_addr, recv_cb->mac_addr, ESP_NOW_ETH_ALEN);
                        ESP_ERROR_CHECK( esp_now_add_peer(peer) );
                        free(peer);   // SDK copied it internally, so free our temp box
                    }

                    /* Indicates that the device has received broadcast ESPNOW data.
                     * state 0 -> 1 means "I have now heard at least one peer". */
                    if (send_param->state == 0) {
                        send_param->state = 1;
                    }

                    /* If receive broadcast ESPNOW data which indicates that the other device has received
                     * broadcast ESPNOW data and the local magic number is bigger than that in the received
                     * broadcast ESPNOW data, stop sending broadcast ESPNOW data and start sending unicast
                     * ESPNOW data.
                     */
                    if (recv_state == 1) {        // the OTHER board has also heard someone => mutual discovery
                        /* The device which has the bigger magic number sends ESPNOW data, the other one
                         * receives ESPNOW data. (the coin-flip tiebreak) */
                        if (send_param->unicast == false && send_param->magic >= recv_magic) {
                    	    ESP_LOGI(TAG, "Start sending unicast data");
                    	    ESP_LOGI(TAG, "send data to "MACSTR"", MAC2STR(recv_cb->mac_addr));

                    	    /* Start sending unicast ESPNOW data. */
                            memcpy(send_param->dest_mac, recv_cb->mac_addr, ESP_NOW_ETH_ALEN); // aim at the peer
                            example_espnow_data_prepare(send_param);
                            if (esp_now_send(send_param->dest_mac, send_param->buffer, send_param->len) != ESP_OK) {
                                ESP_LOGE(TAG, "Send error");
                                example_espnow_deinit(send_param);
                                vTaskDelete(NULL);
                            }
                            else {
                                send_param->broadcast = false;  // flip the state machine into unicast mode
                                send_param->unicast = true;
                            }
                        }
                    }
                }
                else if (ret == EXAMPLE_ESPNOW_DATA_UNICAST) {
                    ESP_LOGI(TAG, "Receive %dth unicast data from: "MACSTR", len: %d", recv_seq, MAC2STR(recv_cb->mac_addr), recv_cb->data_len);

                    /* If receive unicast ESPNOW data, also stop sending broadcast ESPNOW data.
                     * (We're the receiver in this pair; the other board won the magic toss.) */
                    send_param->broadcast = false;
                }
                else {
                    ESP_LOGI(TAG, "Receive error data from: "MACSTR"", MAC2STR(recv_cb->mac_addr)); // CRC failed
                }
                break;
            }
            default:
                ESP_LOGE(TAG, "Callback type error: %d", evt.id);  // unreachable if tags are sane
                break;
        }
    }
}

/* SETUP: build all the state, register callbacks, spawn the worker task.
 * Returns esp_err_t (Result). Notice the repeated cleanup-on-failure blocks —
 * C has no `?` or RAII, so every early return must manually undo prior steps.
 * This is exactly the boilerplate Drop/`?` would erase in Rust. */
static esp_err_t example_espnow_init(void)
{
    // Basically the config and buffers and stuff
    example_espnow_send_param_t *send_param;

    // basic queue. Seems like it can buffer 6 ESP_NOW events.
    // xQueueCreate(capacity, item_size). ≈ sync_channel(6) that copies items by value.
    s_example_espnow_queue = xQueueCreate(ESPNOW_QUEUE_SIZE, sizeof(example_espnow_event_t));
    if (s_example_espnow_queue == NULL) {
        ESP_LOGE(TAG, "Create queue fail");
        return ESP_FAIL;
    }

    /* Initialize ESPNOW and register sending and receiving callback function. */
    ESP_ERROR_CHECK( esp_now_init() );
    ESP_ERROR_CHECK( esp_now_register_send_cb(example_espnow_send_cb) ); // hand SDK our fn pointers
    ESP_ERROR_CHECK( esp_now_register_recv_cb(example_espnow_recv_cb) );
#if CONFIG_ESPNOW_ENABLE_POWER_SAVE
    ESP_ERROR_CHECK( esp_now_set_wake_window(CONFIG_ESPNOW_WAKE_WINDOW) );
    ESP_ERROR_CHECK( esp_wifi_connectionless_module_set_wake_interval(CONFIG_ESPNOW_WAKE_INTERVAL) );
#endif
    /* Set primary master key (shared by both boards; must match). */
    ESP_ERROR_CHECK( esp_now_set_pmk((uint8_t *)CONFIG_ESPNOW_PMK) );

    /* Add broadcast peer information to peer list.
     * Must register the broadcast address before we can send to it. */
    esp_now_peer_info_t *peer = malloc(sizeof(esp_now_peer_info_t));  // Box::new
    if (peer == NULL) {
        ESP_LOGE(TAG, "Malloc peer information fail");
        vQueueDelete(s_example_espnow_queue);   // undo the queue we made above
        s_example_espnow_queue = NULL;
        esp_now_deinit();
        return ESP_FAIL;
    }
    memset(peer, 0, sizeof(esp_now_peer_info_t));   // zero-init the struct
    peer->channel = CONFIG_ESPNOW_CHANNEL;
    peer->ifidx = ESPNOW_WIFI_IF;
    peer->encrypt = false;                          // broadcast peer is unencrypted
    memcpy(peer->peer_addr, s_example_broadcast_mac, ESP_NOW_ETH_ALEN);
    ESP_ERROR_CHECK( esp_now_add_peer(peer) );
    free(peer);   // SDK copied it; free our temp

    /* Initialize sending parameters. This struct is the per-board state bag
     * that gets handed to (and owned by) the worker task. */
    send_param = malloc(sizeof(example_espnow_send_param_t));
    if (send_param == NULL) {
        ESP_LOGE(TAG, "Malloc send parameter fail");
        vQueueDelete(s_example_espnow_queue);   // again, manual unwind
        s_example_espnow_queue = NULL;
        esp_now_deinit();
        return ESP_FAIL;
    }
    memset(send_param, 0, sizeof(example_espnow_send_param_t));
    send_param->unicast = false;          // start in broadcast mode
    send_param->broadcast = true;
    send_param->state = 0;                // haven't heard anyone yet
    send_param->magic = esp_random();     // roll our coin-flip tiebreaker
    send_param->count = CONFIG_ESPNOW_SEND_COUNT;
    send_param->delay = CONFIG_ESPNOW_SEND_DELAY;
    send_param->len = CONFIG_ESPNOW_SEND_LEN;
    send_param->buffer = malloc(CONFIG_ESPNOW_SEND_LEN);  // the packet scratch buffer
    if (send_param->buffer == NULL) {
        ESP_LOGE(TAG, "Malloc send buffer fail");
        free(send_param);                 // free the struct we just made...
        vQueueDelete(s_example_espnow_queue);
        s_example_espnow_queue = NULL;
        esp_now_deinit();
        return ESP_FAIL;
    }
    memcpy(send_param->dest_mac, s_example_broadcast_mac, ESP_NOW_ETH_ALEN);  // first target = broadcast
    example_espnow_data_prepare(send_param);   // fill buffer with the first packet

    /* Spawn the worker thread. Args: fn, name, stack(words), arg, priority, &handle.
     * `send_param` is passed as the void* arg; the task now logically OWNS it
     * and is responsible for freeing it via example_espnow_deinit. */
    xTaskCreate(example_espnow_task, "example_espnow_task", 2048, send_param, 4, NULL);

    return ESP_OK;
}

/* TEARDOWN: free everything the task owns and shut ESP-NOW down. This is the
 * manual Drop impl — called from every exit path in the worker task. */
static void example_espnow_deinit(example_espnow_send_param_t *send_param)
{
    free(send_param->buffer);             // free the inner box first
    free(send_param);                     // then the struct itself
    vQueueDelete(s_example_espnow_queue); // tear down the channel
    s_example_espnow_queue = NULL;
    esp_now_deinit();
}

/* THE ENTRY POINT. Called once at boot, returns void, must not "finish" the
 * meaningful work — here it spawns the worker task and returns, and the task
 * keeps the show running. */
void app_main(void)
{
    //
    // Initialize NVS
    // WiFi needs this flash-backed key/value store for radio calibration.
    esp_err_t ret = nvs_flash_init();
    // If flash layout changed/full, erase and retry. (`||` short-circuits like Rust.)
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK( nvs_flash_erase() );
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK( ret );   // .unwrap()

    // Boilerplate for starting communication
    example_wifi_init();
    // Actual entry
    example_espnow_init();
}

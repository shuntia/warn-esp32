/* Minimal ESP-NOW broadcast: each board shouts a counter every second
 * and prints whatever it hears. Flash this same firmware to two boards.
 *
 * ─── Rust reader's orientation ─────────────────────────────────────────
 * Think of this whole file as ONE binary that boots, runs app_main() once,
 * and never exits. There is no OS launching a process; your firmware IS the
 * program. Closest Rust analog: a #![no_std] bare-metal binary — except
 * ESP-IDF hands you a heap, threads, and a libc, so it feels like `std`.
 * ───────────────────────────────────────────────────────────────────────
 */

/* #include = textual paste of another file's declarations. C has no modules
 * and no `use`; a header just lists the function/type signatures that live in
 * some other .c (or in the SDK). The linker connects the names later. */
#include <string.h>                  // memcpy, snprintf  (think: std::ptr / format!)
#include "freertos/FreeRTOS.h"       // the RTOS core (pdMS_TO_TICKS, etc.)
#include "freertos/task.h"           // tasks = OS threads
#include "nvs_flash.h"               // non-volatile storage (flash key/value)
#include "esp_netif.h"               // network interface glue
#include "esp_event.h"               // event loop the WiFi driver posts to
#include "esp_wifi.h"                // WiFi driver
#include "esp_now.h"                 // the ESP-NOW protocol itself
#include "esp_log.h"                 // ESP_LOGI/E  (think: log::info! / error!)

/* #define = compile-time text substitution, NOT a typed const. The
 * preprocessor literally replaces `CHANNEL` with `1` before compilation.
 * Closest Rust analog: `const CHANNEL: u8 = 1;` but with zero type checking. */
#define CHANNEL 1

/* `static` at file scope = "private to this .c file" (internal linkage).
 * It has NOTHING to do with Rust's `'static` lifetime. Think: a private
 * module-level item that other files can't name. */
static const char *TAG = "bcast";    // log prefix for this "module"

/* The all-FF MAC address means "broadcast — every ESP-NOW device hears it".
 * `[6]` because a MAC is 6 bytes. This is a fixed-size array, like Rust [u8; 6]. */
static const uint8_t BROADCAST_MAC[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

/* RECEIVE CALLBACK.
 * The WiFi driver runs on its own OS thread and calls this function pointer
 * whenever a packet lands. You did not spawn this thread; the SDK owns it.
 *
 * In Rust you'd register a closure (Box<dyn Fn>). C has no closures, so this
 * is a plain function pointer with no captured state — anything it needs must
 * come through globals or its arguments.
 *
 * RULE: keep callbacks SHORT. You're borrowing the WiFi thread; block here and
 * you stall the radio. We only do a quick log, so it's fine. (The original
 * example copies data onto a queue and returns instead — see that file.)
 *
 * `const ... *` params are read-only borrows: a `&[u8]` handed in as
 * (pointer, length). `data` is valid ONLY for the duration of this call —
 * the SDK frees it after you return. Don't stash the pointer. */
static void on_recv(const esp_now_recv_info_t *info, const uint8_t *data, int len)
{
    // %.*s = "print exactly `len` bytes of this non-null-terminated buffer".
    // info->src_addr is the sender's 6-byte MAC.
    ESP_LOGI(TAG, "got %d bytes from %02x:%02x:%02x:%02x:%02x:%02x : %.*s",
             len, info->src_addr[0], info->src_addr[1], info->src_addr[2],
             info->src_addr[3], info->src_addr[4], info->src_addr[5], len, data);
}

/* THE ENTRY POINT. Called once by the ESP-IDF startup code after the chip
 * boots and FreeRTOS is running. Returns void — if it returned, the task that
 * runs it would just end; we never let that happen (infinite loop below). */
void app_main(void)
{
    /* ESP_ERROR_CHECK(x) == `x.unwrap()`. Most SDK calls return esp_err_t,
     * which is an int error code = Result<(), Error> with no Ok payload.
     * On error this macro logs the file/line and aborts (panics + reboots). */

    /* WiFi stores radio calibration in NVS (a flash-backed key/value store),
     * so it must be initialized before WiFi starts. */
    ESP_ERROR_CHECK(nvs_flash_init());

    /* ── Bring WiFi up but DO NOT join any network. ESP-NOW rides on the raw
     * radio; there's no router, no IP, no TCP. This block is pure boilerplate
     * you'll copy into every ESP-NOW project. ── */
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
    ESP_ERROR_CHECK(esp_now_register_recv_cb(on_recv)); // hand the SDK our fn pointer

    /* ESP-NOW refuses to send to any address not in its "peer list", even the
     * broadcast address. So register it first.
     *
     * `esp_now_peer_info_t peer = { .field = val, ... }` is a designated
     * initializer — like a Rust struct literal; unlisted fields are zeroed. */
    esp_now_peer_info_t peer = { .channel = CHANNEL, .ifidx = WIFI_IF_STA, .encrypt = false };
    memcpy(peer.peer_addr, BROADCAST_MAC, 6);  // copy 6 bytes into the struct's array field
    ESP_ERROR_CHECK(esp_now_add_peer(&peer));  // pass a borrow of the struct

    /* ── Broadcast a counter forever. ── */
    char msg[32];          // stack buffer; lives until app_main returns (never). [u8; 32]-ish
    unsigned n = 0;
    while (1) {            // C idiom for `loop {}`
        // snprintf writes into `msg`, returns how many bytes it wrote (the length).
        int len = snprintf(msg, sizeof(msg), "hello %u", n++);
        // Fire-and-forget. esp_now_send copies our bytes into the driver, so it's
        // fine that `msg` is a reused stack buffer. We ignore the return value here.
        esp_now_send(BROADCAST_MAC, (uint8_t *)msg, len);  // cast char* -> uint8_t*
        // Yield the CPU for ~1s so other tasks (incl. the WiFi thread) run.
        // Equivalent to thread::sleep(Duration::from_secs(1)).
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

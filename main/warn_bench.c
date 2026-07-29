#include "esp_log.h"
#include "esp_timer.h"
#include "warn_proto.h"
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

static const char *TAG = "warn_sender";

typedef struct{
    uint64_t t0; // encode start
    uint64_t t1; // complete encode finish & decode start
    uint64_t t2; // decode finish
} timings_t;

static timings_t timings[1000];

static const uint8_t PRIVKEY[WARN_KEY_LEN] = {0x88, 0x0e, 0x1e, 0x51, 0xea, 0xf0, 0x5a, 0x7c, 0x78, 0x88, 0xc1, 0xe8, 0xbd, 0xed, 0x38, 0x7a, 0x55, 0xfd, 0x62, 0xed, 0x64, 0x99, 0x7f, 0x74, 0x64, 0x19, 0xde, 0x40, 0x6d, 0x25, 0x5f, 0x0b};

// Filled in app_main via warn_verifying_key_from_seed(PRIVKEY, PUBKEY).
static uint8_t PUBKEY[WARN_KEY_LEN];


static void loop()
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
            0x01,
            time(NULL)+3,
            time(NULL)+10,
            time(NULL),
            0x12345678, //epicenter_lat
            0x12345678, //epicenter_lon
            0x0001, //radius_10m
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
        size_t out_len=0;
        warn_alert_encode_with_key(&w, tlv_bytes, tlv_len, sk, buf, 256, &out_len);
        timings[event_id].t1 = esp_timer_get_time();
        warn_tlv_builder_free(tlv);
        WarnAlertFields w2;
        const uint8_t *tlv2 = NULL;
        size_t tlv2_len = 0;
        warn_alert_decode_verify(buf, out_len, PUBKEY, &w2, &tlv2, &tlv2_len);
        timings[event_id].t2 = esp_timer_get_time();
    }
    warn_signing_key_free(sk);
    free(buf);
}


void app_main(void){
    WarnStatus key_st = warn_verifying_key_from_seed(PRIVKEY, PUBKEY);
    if (key_st != WarnStatus_Ok) {
        ESP_LOGE(TAG, "failed to derive verifying key: %d", key_st);
        abort();
    }

    loop();

    ESP_LOGI(TAG, "event_id, t0, t1, t2");
    for (int i = 0; i < 1000; i++) {
        ESP_LOGI(TAG, "%u, %llu, %llu, %llu", i, timings[i].t0, timings[i].t1, timings[i].t2);
    }
    while(1){}
}

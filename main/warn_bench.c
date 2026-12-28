#include "esp_log.h"
#include "esp_timer.h"
#include "warn_proto.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "warn_sender";

#define ITERATIONS 1000
/* Distinct packets prepared up front, then cycled through. A pool rather than
 * one per iteration keeps this inside ESP32 DRAM (~28 KB here) while still
 * defeating constant-folding and giving a representative spread of TLV sizes.
 * ITERATIONS need not be a multiple of POOL. */
#define POOL 128
/* Worst case built below: polygon(66) + replaces(66) + circle(12) + name(26). */
#define TLV_CAP 192
#define BUF_CAP 384

typedef struct{
    uint64_t t0; // encode start
    uint64_t t1; // complete encode finish & decode start
    uint64_t t2; // decode finish
} timings_t;

static timings_t timings[ITERATIONS];

/* One fully-prepared packet input: fixed fields plus an already-serialised TLV
 * blob. Everything here is built BEFORE the timing loop so the measurement
 * covers encode+sign and decode+verify only -- not RNG, not heap allocation,
 * not TLV assembly. */
typedef struct {
    WarnAlertFields fields;
    uint8_t tlv[TLV_CAP];
    size_t tlv_len;
} prepared_t;

static prepared_t prepared[POOL];

static const uint8_t PRIVKEY[WARN_KEY_LEN] = {0x88, 0x0e, 0x1e, 0x51, 0xea, 0xf0, 0x5a, 0x7c, 0x78, 0x88, 0xc1, 0xe8, 0xbd, 0xed, 0x38, 0x7a, 0x55, 0xfd, 0x62, 0xed, 0x64, 0x99, 0x7f, 0x74, 0x64, 0x19, 0xde, 0x40, 0x6d, 0x25, 0x5f, 0x0b};

// Filled in app_main via warn_verifying_key_from_seed(PRIVKEY, PUBKEY).
static uint8_t PUBKEY[WARN_KEY_LEN];

/* xorshift32 with a fixed seed: the inputs are random-looking but the run is
 * reproducible, so a re-run of the benchmark measures the same packets. Swap in
 * esp_random() if you want a different draw per boot. */
static uint32_t rng_state = 0x2026u;

static uint32_t rnd(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

/* Uniform in [0, n). */
static uint32_t rnd_below(uint32_t n) { return rnd() % n; }

/* Empirical cumulative distributions (percent) of item counts 1..16, measured
 * over the 1000-alert IPAWS corpus. Drawing from these rather than uniformly
 * makes the benchmark's packet-size distribution match the one the size results
 * are computed from; a uniform draw over-weights long lists badly (mean packet
 * 180 B vs the corpus's 157 B). Both are capped at 16, the spec's TLV limit. */
static const uint8_t SAME_CDF[16] = {34,55,66,74,81,85,88,90,91,92,93,94,94,95,96,100};
static const uint8_t REFS_CDF[16] = {37,48,59,66,71,75,78,81,83,84,86,88,90,91,91,100};

/* Draw a count in 1..16 from a cumulative-percentage table. */
static size_t draw_count(const uint8_t cdf[16])
{
    uint32_t r = rnd_below(100);
    for (size_t k = 0; k < 16; k++) {
        if (r < cdf[k]) return k + 1;
    }
    return 16;
}

/* Fill `prepared` with POOL random packets. The TLV mix mirrors the IPAWS
 * corpus so the size distribution is representative rather than uniform:
 * an alert carries EITHER a polygon (46.8%) or SAME codes (53.2%), never both;
 * 67.4% carry a replaces list; circles are absent from the corpus entirely. */
static void prepare(void)
{
    const uint64_t base = (uint64_t)time(NULL);

    for (size_t i = 0; i < POOL; i++) {
        prepared_t *p = &prepared[i];

        /* ALERT is the packet class and must always be set; UPDATE/CANCEL are
         * modifiers on top of it. */
        uint16_t flags = 0x8000;
        switch (rnd_below(3)) {
            case 1: flags |= 0x4000; break; /* UPDATE */
            case 2: flags |= 0x2000; break; /* CANCEL */
            default: break;
        }

        p->fields.flags        = flags;
        p->fields.timestamp_s  = base + rnd_below(3600);
        p->fields.event_id     = rnd();
        p->fields.seq          = (uint16_t)rnd_below(0x10000);
        p->fields.hazard_major = (uint8_t)(1 + rnd_below(11));
        p->fields.hazard_minor = (uint8_t)rnd_below(4);
        p->fields.urgency      = (uint8_t)rnd_below(5);
        p->fields.severity     = (uint8_t)rnd_below(5);
        p->fields.certainty    = (uint8_t)rnd_below(6);
        p->fields.response     = (uint8_t)rnd_below(9);
        p->fields.onset_s      = p->fields.timestamp_s + rnd_below(600);
        p->fields.expiry_s     = p->fields.onset_s + 60 + rnd_below(21600);
        p->fields.key_id       = rnd();

        WarnTlvBuilder *b = warn_tlv_builder_new();
        if (b == NULL) { ESP_LOGE(TAG, "warn_tlv_builder_new failed"); abort(); }

        /* Location: polygon or SAME codes, mutually exclusive as in the corpus. */
        if (rnd_below(100) < 47) {
            WarnPolygonPoint pts[8];
            size_t n = 3 + rnd_below(6); /* 3..8, the spec's range */
            for (size_t k = 0; k < n; k++) {
                pts[k].lat = (int32_t)rnd();
                pts[k].lon = (int32_t)rnd();
            }
            if (warn_tlv_builder_polygon(b, pts, n) != WarnStatus_Ok) {
                ESP_LOGE(TAG, "polygon push failed"); abort();
            }
        } else {
            uint32_t codes[16];
            size_t n = draw_count(SAME_CDF);
            for (size_t k = 0; k < n; k++) {
                codes[k] = rnd_below(1000000); /* SAME is 6 digits */
            }
            if (warn_tlv_builder_same(b, codes, n) != WarnStatus_Ok) {
                ESP_LOGE(TAG, "same push failed"); abort();
            }
        }

        /* ~67% of corpus alerts carry <references>. */
        if (rnd_below(100) < 67) {
            uint32_t ids[16];
            size_t n = draw_count(REFS_CDF);
            for (size_t k = 0; k < n; k++) {
                ids[k] = rnd();
            }
            if (warn_tlv_builder_replaces(b, ids, n) != WarnStatus_Ok) {
                ESP_LOGE(TAG, "replaces push failed"); abort();
            }
        }

        /* Circles are absent from the corpus but legal; exercise them rarely. */
        if (rnd_below(100) < 5) {
            if (warn_tlv_builder_circle(b, (int32_t)rnd(), (int32_t)rnd(),
                                        (uint16_t)rnd_below(0x10000)) != WarnStatus_Ok) {
                ESP_LOGE(TAG, "circle push failed"); abort();
            }
        }

        /* Hazard name only when the coded taxonomy cannot express the event. */
        if (rnd_below(100) < 10) {
            static const char HAZARD[] = "Earthquake";
            if (warn_tlv_builder_hazard_name(b, HAZARD, sizeof(HAZARD) - 1) != WarnStatus_Ok) {
                ESP_LOGE(TAG, "hazard_name push failed"); abort();
            }
        }

        size_t n = 0;
        const uint8_t *bytes = warn_tlv_builder_bytes(b, &n);
        if (bytes == NULL || n > TLV_CAP) {
            ESP_LOGE(TAG, "TLV blob %u B exceeds TLV_CAP %u", (unsigned)n, (unsigned)TLV_CAP);
            abort();
        }
        /* Copy out so the builder can be freed before the timing loop -- no
         * allocator traffic is measured. */
        memcpy(p->tlv, bytes, n);
        p->tlv_len = n;
        warn_tlv_builder_free(b);
    }
}

static void loop(void)
{
    uint8_t *buf = malloc(BUF_CAP);
    if (buf == NULL) { ESP_LOGE(TAG, "malloc failed"); abort(); }

    // Derive the signing key ONCE; warn_alert_encode re-derived it every call.
    WarnSigningKey *sk = warn_signing_key_new(&PRIVKEY[0]);
    if (sk == NULL) { ESP_LOGE(TAG, "warn_signing_key_new failed"); abort(); }

    for (uint32_t i = 0; i < ITERATIONS; i++) {
        const prepared_t *p = &prepared[i % POOL];
        size_t out_len = 0;

        timings[i].t0 = esp_timer_get_time();
        WarnStatus enc = warn_alert_encode_with_key(&p->fields, p->tlv, p->tlv_len,
                                                    sk, buf, BUF_CAP, &out_len);
        timings[i].t1 = esp_timer_get_time();

        WarnAlertFields w2;
        const uint8_t *tlv2 = NULL;
        size_t tlv2_len = 0;
        WarnStatus dec = warn_alert_decode_verify(buf, out_len, PUBKEY, &w2, &tlv2, &tlv2_len);
        timings[i].t2 = esp_timer_get_time();

        /* Checked outside the timed region. An unchecked failure here would
         * still have produced plausible-looking timings for work never done. */
        if (enc != WarnStatus_Ok) { ESP_LOGE(TAG, "encode %u failed: %d", i, enc); abort(); }
        if (dec != WarnStatus_Ok) { ESP_LOGE(TAG, "decode %u failed: %d", i, dec); abort(); }
        if (tlv2_len != p->tlv_len) {
            ESP_LOGE(TAG, "tlv len mismatch at %u: %u != %u",
                     i, (unsigned)tlv2_len, (unsigned)p->tlv_len);
            abort();
        }
    }
    warn_signing_key_free(sk);
    free(buf);
}


void app_main(void){
    /* Guard against linking a stale libwarn_proto.a: the archive is a prebuilt
     * binary, so a header/library mismatch would otherwise corrupt every field
     * silently. An empty-TLV packet is 6 prefix + 38 fixed + 4 key_id + 64 sig. */
    size_t floor = warn_alert_encoded_len(0);
    if (floor != 112) {
        ESP_LOGE(TAG, "libwarn_proto.a is out of sync with warn_proto.h: "
                      "empty packet is %u B, expected 112 -- rebuild the staticlib",
                 (unsigned)floor);
        abort();
    }
    ESP_LOGI(TAG, "warn_proto v%u.%u, %u B floor",
             warn_version_major(), warn_version_minor(), (unsigned)floor);

    WarnStatus key_st = warn_verifying_key_from_seed(PRIVKEY, PUBKEY);
    if (key_st != WarnStatus_Ok) {
        ESP_LOGE(TAG, "failed to derive verifying key: %d", key_st);
        abort();
    }

    prepare();
    loop();

    /* packet_len lets encode/decode time be related to size after the fact. */
    ESP_LOGI(TAG, "event_id, t0, t1, t2, packet_len");
    for (int i = 0; i < ITERATIONS; i++) {
        ESP_LOGI(TAG, "%u, %llu, %llu, %llu, %u", i, timings[i].t0, timings[i].t1,
                 timings[i].t2, (unsigned)(112 + prepared[i % POOL].tlv_len));
    }
    while(1){}
}

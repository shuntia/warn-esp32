/*
 * warn_proto.h — C ABI for the `warn_proto` Rust library.
 *
 * Build the Rust crate as a staticlib (default in Cargo.toml) to get
 * `target/release/libwarn_proto.a`, then link it into your C project:
 *
 *     cc my_app.c -I include \
 *        target/release/libwarn_proto.a \
 *        -lpthread -ldl -lm -o my_app
 *
 * (On glibc, the Rust std inside the archive needs pthread/dl/m. For a fully
 *  static binary, build the crate for a *-musl target and link with -static.)
 *
 * Memory contract: no function here allocates for you or returns owned pointers.
 * Every output is written into a buffer/struct you provide. After a successful
 * decode, the returned TLV pointer ALIASES your input buffer and is valid only
 * while that buffer lives unmodified.
 */
#ifndef WARN_PROTO_H
#define WARN_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WARN_KEY_LEN 32 /* ed25519 signing seed / verifying key length */
#define WARN_SIG_LEN 64 /* ed25519 signature length                    */

/* Result code for every fallible call. 0 == success. */
typedef enum WarnStatus {
    WarnStatus_Ok = 0,
    WarnStatus_NullPointer = 1,
    WarnStatus_BufferTooSmall = 2,
    WarnStatus_BadKey = 3,
    WarnStatus_TlvSize = 10,
    WarnStatus_TlvVariant = 11,
    WarnStatus_TlvFormat = 12,
    WarnStatus_TlvEnd = 13, /* iteration complete */
    WarnStatus_DecodeSize = 20,
    WarnStatus_DecodeAlignment = 21,
    WarnStatus_DecodeValidity = 22,
    WarnStatus_BadMagic = 30,
    WarnStatus_BadVersion = 31,
    WarnStatus_BadSignature = 32,
    WarnStatus_Unsupported = 33
} WarnStatus;

typedef uint16_t Flags; /* ALERT flags (bitfield) */

/* Flat view of an ALERT's fixed fields. The TLV payload is separate. */
typedef struct WarnAlertFields {
    Flags    flags;
    uint64_t timestamp_s;
    uint32_t event_id;
    uint16_t seq;
    uint8_t  hazard_major;
    uint8_t  hazard_minor;
    uint8_t  urgency;
    uint8_t  severity;
    uint8_t  certainty;
    uint8_t  response;
    uint64_t onset_s;
    uint64_t expiry_s;
    uint32_t key_id;
} WarnAlertFields;

/* ---- encode / decode -------------------------------------------------- */

/* Bytes warn_alert_encode() writes for a TLV payload of `tlv_len` bytes. */
size_t warn_alert_encoded_len(size_t tlv_len);

/* Derive the 32-byte public key from a 32-byte signing seed. */
WarnStatus warn_verifying_key_from_seed(const uint8_t *signing_seed,
                                        uint8_t *out_verifying_key);

/* Encode + sign an ALERT into `out` (size it via warn_alert_encoded_len). */
WarnStatus warn_alert_encode(const WarnAlertFields *fields,
                             const uint8_t *tlv, size_t tlv_len,
                             const uint8_t *signing_seed,
                             uint8_t *out, size_t out_cap,
                             size_t *out_len);

/* Pre-parsed signing key. warn_alert_encode() re-derives the public key from the
 * seed on every call (~half the encode cost); build this once and reuse it to
 * pay that derivation only once. */
typedef struct WarnSigningKey WarnSigningKey; /* opaque */
WarnSigningKey *warn_signing_key_new(const uint8_t *signing_seed); /* NULL on bad arg */
void warn_signing_key_free(WarnSigningKey *key);

/* Same as warn_alert_encode() but signs with a pre-parsed key. Output identical. */
WarnStatus warn_alert_encode_with_key(const WarnAlertFields *fields,
                                      const uint8_t *tlv, size_t tlv_len,
                                      const WarnSigningKey *key,
                                      uint8_t *out, size_t out_cap,
                                      size_t *out_len);

/* Decode + verify an ALERT. `out_tlv_ptr` aliases into `bytes` (may be NULL). */
WarnStatus warn_alert_decode_verify(const uint8_t *bytes, size_t len,
                                    const uint8_t *verifying_key,
                                    WarnAlertFields *out_fields,
                                    const uint8_t **out_tlv_ptr,
                                    size_t *out_tlv_len);

/* ---- ancestral (unverified) inspection -------------------------------- */

/* Basic, UNVERIFIED header info recovered from a raw packet without a key.
 * None of these fields are authenticated; use them only to triage a packet
 * (is it WARN? supported version? which key id?) before verifying it. */
typedef struct WarnAncestralInfo {
    uint8_t  magic[4];          /* magic tag as found in the packet      */
    bool     magic_ok;          /* magic == "WARN"                       */
    uint8_t  v_major;           /* advertised major version              */
    uint8_t  v_minor;           /* advertised minor version              */
    bool     version_supported; /* this lib's major can decode v_major   */
    uint32_t key_id;            /* claimed signing key id                */
    uint8_t  sig[WARN_SIG_LEN]; /* raw ed25519 signature (unverified)    */
    const uint8_t *body_ptr;    /* unverified body; aliases `bytes`      */
    size_t   body_len;          /* body length in bytes                  */

    /* Unverified ALERT header. Valid only when `is_alert`; else all zero.
     * Read straight off the wire — NOT authenticated. Mirrors WarnAlertFields
     * (key_id is above). Handy to triage/route a packet (e.g. by event_id)
     * before a verifying decode. */
    bool     is_alert;
    Flags    flags;
    uint64_t timestamp_s;
    uint32_t event_id;
    uint16_t seq;
    uint8_t  hazard_major;
    uint8_t  hazard_minor;
    uint8_t  urgency;
    uint8_t  severity;
    uint8_t  certainty;
    uint8_t  response;
    uint64_t onset_s;
    uint64_t expiry_s;
} WarnAncestralInfo;

/* Extract basic, UNVERIFIED info from a raw packet (no key, no signature check).
 * `out_info->body_ptr` aliases into `bytes` and is valid only while `bytes`
 * lives unmodified. Returns WarnStatus_Ok, or a Decode* status if too short. */
WarnStatus warn_ancestral_decode(const uint8_t *bytes, size_t len,
                                 WarnAncestralInfo *out_info);

/* This library's protocol version (compare against WarnAncestralInfo fields). */
uint8_t warn_version_major(void);
uint8_t warn_version_minor(void);

/* ---- human-readable formatting ----------------------------------------- */

/* Render a decoded alert (fields + its TLV payload) as a NUL-terminated string.
 * `pretty` = false -> one compact line; true -> indented multi-line.
 * `out` is always NUL-terminated when out_cap > 0. *out_len (optional) gets the
 * length the full string needs excluding the NUL (snprintf-style). Returns
 * WarnStatus_BufferTooSmall if the text was truncated (partial result is valid). */
WarnStatus warn_alert_format(const WarnAlertFields *fields,
                             const uint8_t *tlv, size_t tlv_len,
                             bool pretty,
                             char *out, size_t out_cap, size_t *out_len);

/* alloc variant: returns an owned NUL-terminated string (NULL on OOM). Free it
 * with warn_string_free. Requires the `alloc` Cargo feature. */
char *warn_alert_to_string(const WarnAlertFields *fields,
                           const uint8_t *tlv, size_t tlv_len, bool pretty);
void warn_string_free(char *s);

// Flags

bool is_alert(const Flags *flags);

void set_alert(Flags *flags, bool alert);

bool is_update(const Flags *flags);

void set_update(Flags *flags, bool update);

bool is_cancel(const Flags *flags);

void set_cancel(Flags *flags, bool cancel);

bool is_test(const Flags *flags);

void set_test(Flags *flags, bool test);

/* ---- TLV reading ------------------------------------------------------- */

typedef enum WarnTlvKind {
    WarnTlvKind_Unused = 0,
    WarnTlvKind_HazardName = 1,
    WarnTlvKind_Polygon = 2,
    WarnTlvKind_Replaces = 3,
    WarnTlvKind_Same = 4,
    WarnTlvKind_Circle = 5
} WarnTlvKind;

typedef struct WarnPolygonPoint {
    int32_t lat;
    int32_t lon;
} WarnPolygonPoint;

/* A decoded TLV element. `kind` selects which fields are meaningful. */
typedef struct WarnTlvElement {
    WarnTlvKind kind;
    const uint8_t *name_ptr;          /* HazardName: aliases source buffer */
    size_t name_len;                  /* HazardName: UTF-8 byte length     */
    WarnPolygonPoint polygon[8];      /* Polygon: [0..polygon_len)         */
    size_t polygon_len;
    uint32_t replaces[16];            /* Replaces: [0..replaces_len)       */
    size_t replaces_len;
    uint32_t same[16];                /* Same: [0..same_len)               */
    size_t same_len;
    int32_t circle_lat;               /* Circle: epicenter, 100 nanodeg     */
    int32_t circle_lon;
    uint16_t circle_radius_10m;       /* Circle: radius, 10 m units         */
} WarnTlvElement;

/* Opaque TLV cursor. Initialise with warn_tlv_reader_init; do not touch fields. */
typedef struct WarnTlvReader {
    const uint8_t *ptr;
    size_t len;
    size_t cursor;
} WarnTlvReader;

WarnStatus warn_tlv_reader_init(WarnTlvReader *reader,
                                const uint8_t *tlv, size_t tlv_len);

/* Returns WarnStatus_Ok (out filled), WarnStatus_TlvEnd, or a Tlv* error. */
WarnStatus warn_tlv_next(WarnTlvReader *reader, WarnTlvElement *out);

/* ---- TLV building (heap-backed; requires the `alloc` Cargo feature) ----
 *
 * Assemble a TLV payload without sizing a buffer up front. Lifecycle:
 *   WarnTlvBuilder *b = warn_tlv_builder_new();
 *   warn_tlv_builder_hazard_name(b, "Earthquake", 10);
 *   size_t n; const uint8_t *p = warn_tlv_builder_bytes(b, &n);
 *   ... use p[0..n], e.g. pass to warn_alert_encode ...
 *   warn_tlv_builder_free(b);
 *
 * The builder owns its heap buffer; ALWAYS pair _new with _free. The pointer
 * from _bytes aliases that buffer and is invalidated by any later push or _free.
 * These need a global allocator: when linking the no_std staticlib into a C/IDF
 * project, build the crate with the `libc-alloc` feature (forwards to malloc). */
typedef struct WarnTlvBuilder WarnTlvBuilder; /* opaque */

WarnTlvBuilder *warn_tlv_builder_new(void);
void warn_tlv_builder_free(WarnTlvBuilder *b);
size_t warn_tlv_builder_len(const WarnTlvBuilder *b);

/* Borrow the blob built so far; writes length to *out_len (may be NULL). */
const uint8_t *warn_tlv_builder_bytes(const WarnTlvBuilder *b, size_t *out_len);

WarnStatus warn_tlv_builder_unused(WarnTlvBuilder *b);
/* `name` is `name_len` bytes of UTF-8 (validated, then copied). */
WarnStatus warn_tlv_builder_hazard_name(WarnTlvBuilder *b,
                                        const char *name, size_t name_len);
WarnStatus warn_tlv_builder_polygon(WarnTlvBuilder *b,
                                    const WarnPolygonPoint *points, size_t n);
WarnStatus warn_tlv_builder_replaces(WarnTlvBuilder *b,
                                     const uint32_t *ids, size_t n);
WarnStatus warn_tlv_builder_same(WarnTlvBuilder *b,
                                 const uint32_t *codes, size_t n);
WarnStatus warn_tlv_builder_circle(WarnTlvBuilder *b,
                                   int32_t lat, int32_t lon,
                                   uint16_t radius_10m);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* WARN_PROTO_H */

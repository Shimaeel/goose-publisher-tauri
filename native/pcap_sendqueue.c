/**
 * @file pcap_sendqueue.c
 * @brief GOOSE PCAP Replay & Publisher Tool for IEC 61850 Testing
 * 
 * @details
 * This tool provides two operational modes for GOOSE message transmission:
 * 
 * ## 1. REPLAY MODE (Default)
 * Replays GOOSE packets from a PCAP file with original inter-packet timing.
 * Useful for reproducing captured traffic for testing IED behavior.
 * 
 * ## 2. PUBLISH MODE (--publish)
 * Implements IEC 61850-8-1 compliant GOOSE retransmission with exponential
 * backoff timing pattern: T → 2T → 4T → ... → maxInterval
 * 
 * ## Architecture
 * @code
 * ┌─────────────────┐     ┌────────────────┐     ┌─────────────┐
 * │  PCAP File      │────▶│ pcap_sendqueue │────▶│  Network    │
 * │  (template)     │     │  (this tool)   │     │  Interface  │
 * └─────────────────┘     └────────────────┘     └─────────────┘
 *                                │
 *                         ┌──────┴──────┐
 *                         │ goose_parser│
 *                         │  (ASN.1/BER)│
 *                         └─────────────┘
 * @endcode
 * 
 * ## Usage Examples
 * @code{.sh}
 * # Replay mode - single replay with current timestamps
 * pcap_sendqueue capture.pcap --current-time
 * 
 * # Replay mode - 5 iterations with 1 second delay
 * pcap_sendqueue capture.pcap --iterations 5 --delay 1.0
 * 
 * # Publish mode - IEC 61850 retransmission
 * pcap_sendqueue capture.pcap --publish --retrans-time 4 --max-retrans 5
 * 
 * # Publish mode with data changes
 * pcap_sendqueue capture.pcap --publish --sps 0 1 --mv-float 5 123.45
 * @endcode
 * 
 * ## IEC 61850 Timing Reference
 * @code
 * State Change Event
 *      │
 *      ├──▶ GOOSE (stNum++, sqNum=0)     @ t=0
 *      ├──▶ GOOSE (sqNum=1)              @ t=T
 *      ├──▶ GOOSE (sqNum=2)              @ t=T+2T
 *      ├──▶ GOOSE (sqNum=3)              @ t=T+2T+4T
 *      └──▶ GOOSE (sqNum=n)              @ t=maxInterval (steady state)
 * @endcode
 * 
 * @author GOOSE Publisher Team
 * @version 2.0.0
 * @date 2026
 * 
 * @see goose_parser.h for GOOSE PDU parsing functions
 * @see IEC 61850-8-1 for GOOSE protocol specification
 */

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <winsock2.h>
#include <windows.h>

#include "goose_parser.h"

/**
 * @brief Updates the GOOSE PDU timestamp field (t) with current UTC time.
 * 
 * @details
 * Converts Windows FILETIME to IEC 61850 UTCTime format:
 * - First 4 bytes: Seconds since Unix epoch (big-endian)
 * - Next 4 bytes: Fraction of second as 32-bit value (big-endian)
 * 
 * The fraction is calculated as: (nanoseconds / 10^9) * 2^32
 * 
 * @param[in,out] f Pointer to the GOOSE field reference for 't' field.
 *                  Must have vtype == GOOSE_VTYPE_UTCTIME and value_len == 8.
 *                  On return, the 8-byte value is updated in place.
 * 
 * @note This function modifies the packet buffer directly (zero-copy).
 * @warning No action taken if field is NULL, wrong type, or wrong length.
 * 
 * @par Example
 * @code{.c}
 * GooseFieldRef fields[16];
 * size_t field_count = 16;
 * goose_parse_pdu(pdu, pdu_len, fields, &field_count, mms, &mms_count);
 * 
 * for (size_t i = 0; i < field_count; i++) {
 *     if (fields[i].id == GOOSE_FID_T) {
 *         goose_set_current_time(&fields[i]);
 *         break;
 *     }
 * }
 * @endcode
 */
static void goose_set_current_time(const GooseFieldRef *f)
{
    if (!f || f->vtype != GOOSE_VTYPE_UTCTIME || f->value_len != 8)
        return;

    FILETIME ft;
    ULARGE_INTEGER uli;

    GetSystemTimeAsFileTime(&ft);

    uli.LowPart  = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;

    uint64_t unix_time_100ns =
        uli.QuadPart - 116444736000000000ULL;

    uint32_t sec  = (uint32_t)(unix_time_100ns / 10000000ULL);
    uint32_t frac = (uint32_t)(
        ((unix_time_100ns % 10000000ULL) * 0x100000000ULL) / 10000000ULL
    );

    sec  = htonl(sec);
    frac = htonl(frac);

    memcpy((uint8_t *)f->value, &sec, 4);
    memcpy((uint8_t *)f->value + 4, &frac, 4);
}

/**
 * @brief Gets current system time as a POSIX timeval structure.
 * 
 * @details
 * Converts Windows FILETIME (100-nanosecond intervals since 1601) to
 * Unix timeval (seconds and microseconds since 1970).
 * 
 * Conversion formula:
 * @code
 * unix_100ns = FILETIME - 116444736000000000  // Offset from 1601 to 1970
 * tv_sec  = unix_100ns / 10,000,000
 * tv_usec = (unix_100ns % 10,000,000) / 10
 * @endcode
 * 
 * @param[out] tv Pointer to timeval structure to fill.
 *                tv->tv_sec = seconds since 1970-01-01 00:00:00 UTC
 *                tv->tv_usec = microseconds (0-999999)
 * 
 * @par Example
 * @code{.c}
 * struct timeval now;
 * get_now(&now);
 * printf("Current time: %ld.%06ld\n", now.tv_sec, now.tv_usec);
 * @endcode
 */
static void get_now(struct timeval *tv)
{
    FILETIME ft;
    ULARGE_INTEGER uli;

    GetSystemTimeAsFileTime(&ft);
    uli.LowPart  = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;

    uint64_t unix_100ns =
        uli.QuadPart - 116444736000000000ULL;

    tv->tv_sec  = (long)(unix_100ns / 10000000ULL);
    tv->tv_usec = (long)((unix_100ns % 10000000ULL) / 10);
}

/**
 * @brief Updates the GOOSE stNum (State Number) field in a packet.
 * 
 * @details
 * The stNum field identifies the state change count. Per IEC 61850-8-1:
 * - Increments by 1 on each state change (data value change)
 * - Wraps around at 2^32 (practical limit depends on field size)
 * 
 * The value is written in big-endian format to match BER encoding.
 * 
 * @param[in,out] f Pointer to the GOOSE field reference for stNum.
 *                  Must have vtype == GOOSE_VTYPE_UINT.
 * @param[in] stnum The new state number value to write.
 * 
 * @note Supports field lengths of 1-4 bytes (typical is 4).
 * 
 * @par Example
 * @code{.c}
 * GooseFieldRef *f_stnum = find_field(fields, field_count, GOOSE_FID_STNUM);
 * update_stnum(f_stnum, 42);  // Set stNum to 42
 * @endcode
 */
static void update_stnum(const GooseFieldRef *f, uint32_t stnum)
{
    if (!f || f->vtype != GOOSE_VTYPE_UINT)
        return;

    uint8_t *dst = (uint8_t *)f->value;
    size_t len = f->value_len;

    memset(dst, 0, len);
    for (size_t i = 0; i < len && i < 4; i++) {
        dst[len - 1 - i] = (stnum >> (i * 8)) & 0xFF;
    }
}

/**
 * @brief Updates the GOOSE sqNum (Sequence Number) field in a packet.
 * 
 * @details
 * The sqNum field counts retransmissions within a state. Per IEC 61850-8-1:
 * - Resets to 0 on state change (when stNum increments)
 * - Increments by 1 on each retransmission
 * - Helps receivers detect lost messages
 * 
 * @param[in,out] f Pointer to the GOOSE field reference for sqNum.
 *                  Must have vtype == GOOSE_VTYPE_UINT.
 * @param[in] sqnum The new sequence number value to write.
 * 
 * @par IEC 61850 Sequence Example
 * @code
 * stNum=1, sqNum=0  ← State change (new data)
 * stNum=1, sqNum=1  ← Retransmission 1
 * stNum=1, sqNum=2  ← Retransmission 2
 * stNum=2, sqNum=0  ← Next state change
 * @endcode
 */
static void update_sqnum(const GooseFieldRef *f, uint32_t sqnum)
{
    if (!f || f->vtype != GOOSE_VTYPE_UINT)
        return;

    uint8_t *dst = (uint8_t *)f->value;
    size_t len = f->value_len;

    memset(dst, 0, len);
    for (size_t i = 0; i < len && i < 4; i++) {
        dst[len - 1 - i] = (sqnum >> (i * 8)) & 0xFF;
    }
}

/**
 * @brief Updates an MMS Boolean value (SPS - Single Point Status).
 * 
 * @details
 * SPS represents a single binary status (ON/OFF, TRUE/FALSE).
 * In MMS encoding: 0x00 = FALSE, non-zero (typically 0xFF) = TRUE.
 * 
 * @param[in,out] m Pointer to MmsDataRef for the boolean element.
 *                  Must have type == MMS_TYPE_BOOLEAN.
 * @param[in] value The boolean value: 0 = FALSE, non-zero = TRUE.
 * 
 * @par IEC 61850 Data Model
 * @code
 * LN.SPS.stVal → Boolean (0x83 tag in MMS)
 * @endcode
 * 
 * @par Example
 * @code{.c}
 * MmsDataRef *sps = &mms[0];  // First element is SPS
 * update_mms_boolean(sps, 1); // Set to TRUE
 * @endcode
 */
static void update_mms_boolean(MmsDataRef *m, int value)
{
    if (!m || m->type != MMS_TYPE_BOOLEAN || m->value_len < 1)
        return;
    
    uint8_t *dst = (uint8_t *)m->value;
    dst[0] = value ? 0xFF : 0x00;
}

/**
 * @brief Updates an MMS BitString value (DPS or Quality).
 * 
 * @details
 * BitStrings in IEC 61850 are used for:
 * - **DPS (Double Point Status)**: 2 bits representing 4 states
 *   - 00 = Intermediate
 *   - 01 = OFF
 *   - 10 = ON
 *   - 11 = Bad state
 * - **Quality**: 13 bits encoding validity, source, etc.
 * 
 * MMS BitString encoding:
 * - Byte 0: Number of unused (padding) bits in last byte
 * - Bytes 1+: Bit values, left-aligned (MSB first)
 * 
 * @param[in,out] m Pointer to MmsDataRef for the bitstring element.
 *                  Must have type == MMS_TYPE_BIT_STRING.
 * @param[in] value The bitstring value (left-aligned in uint16_t).
 * @param[in] num_bits Number of significant bits (2 for DPS, 13 for Quality).
 * 
 * @par Example - DPS
 * @code{.c}
 * // Set DPS to ON (binary 10)
 * update_mms_bitstring(dps_ref, 0x8000, 2);  // 10 left-aligned
 * // Or using shift: update_mms_bitstring(dps_ref, 2 << 14, 2);
 * @endcode
 * 
 * @par Example - Quality
 * @code{.c}
 * // Set Quality to "good" (all zeros)
 * update_mms_bitstring(quality_ref, 0x0000, 13);
 * @endcode
 */
static void update_mms_bitstring(MmsDataRef *m, uint16_t value, int num_bits)
{
    if (!m || m->type != MMS_TYPE_BIT_STRING || m->value_len < 2)
        return;
    
    uint8_t *dst = (uint8_t *)m->value;
    
    /* First byte is padding bits count */
    int total_bits_in_bytes = (int)((m->value_len - 1) * 8);
    int padding = total_bits_in_bytes - num_bits;
    if (padding < 0) padding = 0;
    dst[0] = (uint8_t)padding;
    
    /* Write value (big-endian, left-aligned) */
    if (m->value_len >= 2) {
        dst[1] = (value >> 8) & 0xFF;
    }
    if (m->value_len >= 3) {
        dst[2] = value & 0xFF;
    }
}

/**
 * @brief Updates an MMS Integer value (MV - Measured Value).
 * 
 * @details
 * Measured values in IEC 61850 can be integers representing:
 * - Raw ADC counts
 * - Scaled engineering values
 * - Status codes
 * 
 * The value is written in big-endian BER integer format.
 * 
 * @param[in,out] m Pointer to MmsDataRef for the integer element.
 *                  Must have type == MMS_TYPE_INTEGER or MMS_TYPE_UNSIGNED.
 * @param[in] value The integer value to write (signed 32-bit).
 * 
 * @par Example
 * @code{.c}
 * MmsDataRef *mv = &mms[5];      // MV at index 5
 * update_mms_integer(mv, 1234);  // Set to 1234
 * @endcode
 */
static void update_mms_integer(MmsDataRef *m, int32_t value)
{
    if (!m || (m->type != MMS_TYPE_INTEGER && m->type != MMS_TYPE_UNSIGNED))
        return;
    
    uint8_t *dst = (uint8_t *)m->value;
    size_t len = m->value_len;
    
    /* Write big-endian */
    for (size_t i = 0; i < len && i < 4; i++) {
        dst[len - 1 - i] = (value >> (i * 8)) & 0xFF;
    }
}

/**
 * @brief Updates an MMS Floating Point value (MV - Measured Value as float).
 * 
 * @details
 * Floating point measured values in IEC 61850 follow MMS encoding:
 * - Byte 0: Exponent width (8 for IEEE 754 single precision)
 * - Bytes 1-4: IEEE 754 float in big-endian byte order
 * 
 * @param[in,out] m Pointer to MmsDataRef for the float element.
 *                  Must have type == MMS_TYPE_FLOATING_POINT and value_len >= 5.
 * @param[in] value The float value to write.
 * 
 * @note MMS float encoding differs from raw IEEE 754 by the exponent width prefix.
 * 
 * @par Example
 * @code{.c}
 * MmsDataRef *mv = &mms[5];           // MV at index 5
 * update_mms_float(mv, 123.456f);     // Set to 123.456
 * @endcode
 */
static void update_mms_float(MmsDataRef *m, float value)
{
    if (!m || m->type != MMS_TYPE_FLOATING_POINT || m->value_len < 5)
        return;
    
    uint8_t *dst = (uint8_t *)m->value;
    
    /* First byte is exponent width (8 for IEEE 754 single) */
    dst[0] = 8;
    
    /* Copy float as big-endian */
    uint32_t *fptr = (uint32_t *)&value;
    uint32_t fval = htonl(*fptr);
    memcpy(dst + 1, &fval, 4);
}

/* ============================================================================
 * BER ENCODING HELPERS (for custom GOOSE structure)
 * ============================================================================ */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} ByteBuf;

static int buf_reserve(ByteBuf *b, size_t add)
{
    if (!b) return 0;
    if (b->len + add <= b->cap) return 1;
    size_t newcap = b->cap ? b->cap : 256;
    while (newcap < b->len + add) newcap *= 2;
    uint8_t *p = (uint8_t *)realloc(b->data, newcap);
    if (!p) return 0;
    b->data = p;
    b->cap = newcap;
    return 1;
}

static int buf_append(ByteBuf *b, const void *data, size_t len)
{
    if (!buf_reserve(b, len)) return 0;
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 1;
}

static size_t ber_encode_length(uint8_t *out, size_t len)
{
    if (len < 128) {
        out[0] = (uint8_t)len;
        return 1;
    } else if (len <= 0xFF) {
        out[0] = 0x81;
        out[1] = (uint8_t)len;
        return 2;
    } else if (len <= 0xFFFF) {
        out[0] = 0x82;
        out[1] = (uint8_t)(len >> 8);
        out[2] = (uint8_t)(len & 0xFF);
        return 3;
    } else {
        out[0] = 0x83;
        out[1] = (uint8_t)(len >> 16);
        out[2] = (uint8_t)(len >> 8);
        out[3] = (uint8_t)(len & 0xFF);
        return 4;
    }
}

static int buf_append_tlv(ByteBuf *b, uint8_t tag, const uint8_t *value, size_t vlen)
{
    uint8_t len_buf[4];
    size_t len_len = ber_encode_length(len_buf, vlen);
    if (!buf_append(b, &tag, 1)) return 0;
    if (!buf_append(b, len_buf, len_len)) return 0;
    if (vlen > 0 && !buf_append(b, value, vlen)) return 0;
    return 1;
}

static int append_mms_entry(ByteBuf *b, const DatasetEntry *e)
{
    if (!b || !e) return 0;
    uint8_t tag = 0x00;
    uint8_t value[8];
    size_t vlen = 0;

    switch (e->data_type) {
        case 0: /* SPS Boolean */
            tag = 0x83;
            value[0] = (e->int_value ? 0xFF : 0x00);
            vlen = 1;
            break;
        case 1: { /* DPS BitString (2 bits) */
            tag = 0x84;
            value[0] = 6; /* padding bits */
            value[1] = (uint8_t)((e->int_value & 0x03) << 6);
            vlen = 2;
            break;
        }
        case 2: { /* MV Integer */
            tag = 0x85;
            uint32_t v = htonl((uint32_t)e->int_value);
            memcpy(value, &v, 4);
            vlen = 4;
            break;
        }
        case 3: { /* MV Float */
            tag = 0x87;
            value[0] = 8; /* exponent width */
            uint32_t fbits;
            memcpy(&fbits, &e->float_value, sizeof(float));
            fbits = htonl(fbits);
            memcpy(value + 1, &fbits, 4);
            vlen = 5;
            break;
        }
        case 4: { /* Quality BitString (13 bits) */
            tag = 0x84;
            uint16_t bits = (uint16_t)((e->int_value & 0x1FFF) << 3);
            value[0] = 3; /* padding bits */
            value[1] = (uint8_t)((bits >> 8) & 0xFF);
            value[2] = (uint8_t)(bits & 0xFF);
            vlen = 3;
            break;
        }
        default:
            return 0;
    }

    return buf_append_tlv(b, tag, value, vlen);
}

static int build_goose_pdu(const GooseConfig *cfg, uint8_t **out_pdu, size_t *out_len)
{
    if (!cfg || !out_pdu || !out_len) return 0;

    ByteBuf all_data = {0};
    ByteBuf inner = {0};

    for (int i = 0; i < cfg->entry_count; i++) {
        if (!append_mms_entry(&all_data, &cfg->entries[i])) {
            free(all_data.data);
            free(inner.data);
            return 0;
        }
    }

    /* gocbRef [0] */
    if (!buf_append_tlv(&inner, 0x80, (const uint8_t *)cfg->gocb_ref, strlen(cfg->gocb_ref))) {
        goto fail;
    }

    /* timeAllowedToLive [1] */
    {
        uint32_t ttl = htonl((uint32_t)cfg->ttl_ms);
        if (!buf_append_tlv(&inner, 0x81, (uint8_t *)&ttl, 4)) goto fail;
    }

    /* datSet [2] */
    if (!buf_append_tlv(&inner, 0x82, (const uint8_t *)cfg->dat_set, strlen(cfg->dat_set))) {
        goto fail;
    }

    /* goID [3] (optional) */
    if (cfg->go_id[0] != '\0') {
        if (!buf_append_tlv(&inner, 0x83, (const uint8_t *)cfg->go_id, strlen(cfg->go_id))) goto fail;
    }

    /* t [4] UTC time (8 bytes, will be updated later) */
    {
        uint8_t tval[8] = {0};
        if (!buf_append_tlv(&inner, 0x84, tval, sizeof(tval))) goto fail;
    }

    /* stNum [5] */
    {
        uint32_t stnum = htonl(1U);
        if (!buf_append_tlv(&inner, 0x85, (uint8_t *)&stnum, 4)) goto fail;
    }

    /* sqNum [6] */
    {
        uint32_t sqnum = htonl(0U);
        if (!buf_append_tlv(&inner, 0x86, (uint8_t *)&sqnum, 4)) goto fail;
    }

    /* test [7] */
    {
        uint8_t test = cfg->test ? 0xFF : 0x00;
        if (!buf_append_tlv(&inner, 0x87, &test, 1)) goto fail;
    }

    /* confRev [8] */
    {
        uint32_t conf_rev = htonl((uint32_t)cfg->conf_rev);
        if (!buf_append_tlv(&inner, 0x88, (uint8_t *)&conf_rev, 4)) goto fail;
    }

    /* ndsCom [9] */
    {
        uint8_t nds = cfg->ndscom ? 0xFF : 0x00;
        if (!buf_append_tlv(&inner, 0x89, &nds, 1)) goto fail;
    }

    /* numDatSetEntries [10] */
    {
        uint32_t num = htonl((uint32_t)cfg->entry_count);
        if (!buf_append_tlv(&inner, 0x8A, (uint8_t *)&num, 4)) goto fail;
    }

    /* allData [11] constructed */
    if (!buf_append_tlv(&inner, 0xAB, all_data.data, all_data.len)) goto fail;

    /* Wrap in Application 1 (0x61) */
    {
        ByteBuf pdu = {0};
        if (!buf_append_tlv(&pdu, 0x61, inner.data, inner.len)) {
            free(pdu.data);
            goto fail;
        }
        *out_pdu = pdu.data;
        *out_len = pdu.len;
    }

    free(all_data.data);
    free(inner.data);
    return 1;

fail:
    free(all_data.data);
    free(inner.data);
    return 0;
}

/**
 * @brief Performs a high-precision sleep using busy-wait loop.
 * 
 * @details
 * Windows Sleep() has millisecond granularity which is too coarse for
 * IEC 61850 GOOSE timing (often 1-4ms). This function uses the high-resolution
 * performance counter for sub-millisecond precision.
 * 
 * @warning This function uses busy-waiting which consumes 100% CPU during sleep.
 *          Use only for short durations where precision is critical.
 * 
 * @param[in] ms Duration to sleep in milliseconds (can be fractional).
 *               If <= 0, function returns immediately.
 * 
 * @par Implementation
 * @code
 * QueryPerformanceFrequency() → Get timer frequency
 * QueryPerformanceCounter()   → Get start time
 * Busy-loop until elapsed >= target
 * @endcode
 * 
 * @par Example
 * @code{.c}
 * sleep_precise_ms(4.0);   // Sleep exactly 4ms
 * sleep_precise_ms(0.5);   // Sleep 500 microseconds
 * @endcode
 */
static void sleep_precise_ms(double ms)
{
    if (ms <= 0) return;

    LARGE_INTEGER freq, start, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);

    double target_ticks = (ms / 1000.0) * freq.QuadPart;

    /* Busy-wait for sub-millisecond precision */
    do {
        QueryPerformanceCounter(&now);
    } while ((now.QuadPart - start.QuadPart) < target_ticks);
}

/**
 * @brief Prints command-line usage information to stdout.
 * 
 * @details
 * Displays all available options organized by mode:
 * - REPLAY MODE: --current-time, --iterations, --delay
 * - PUBLISH MODE: --publish, --retrans-time, --max-retrans, etc.
 * - DATA CHANGES: --sps, --dps, --mv-int, --mv-float, --quality
 */
static void print_usage(void)
{
    printf("GOOSE PCAP Tool - Replay & Publish\n\n");
    printf("Usage: pcap_sendqueue <pcap_file> [options]\n\n");
    printf("REPLAY MODE (default):\n");
    printf("  --current-time         Use current system time instead of capture time\n");
    printf("  --iterations <N>       Replay PCAP N times (default: 1)\n");
    printf("  --delay <seconds>      Delay between iterations (default: 0)\n\n");
    printf("PUBLISH MODE (IEC 61850 retransmission):\n");
    printf("  --publish              Enable GOOSE publish mode (T, 2T, 4T...)\n");
    printf("  --retrans-time <ms>    Initial retransmission time T (default: 4)\n");
    printf("  --max-retrans <N>      Max repetitions R per state (default: 5)\n");
    printf("  --max-interval <ms>    Maximum interval cap (default: 1000)\n");
    printf("  --state-changes <N>    Number of state changes (default: 1)\n");
    printf("  --state-delay <sec>    Delay between state changes (default: 2.0)\n\n");
    printf("CUSTOM GOOSE STRUCTURE (use with --publish):\n");
    printf("  --custom-structure     Enable custom GOOSE PDU/dataset\n");
    printf("  --gocb-ref <str>       gocbRef string\n");
    printf("  --dat-set <str>        datSet string\n");
    printf("  --go-id <str>          goID string (optional)\n");
    printf("  --conf-rev <n>         confRev (default: 1)\n");
    printf("  --ttl <ms>             timeAllowedToLive in ms (default: 1000)\n");
    printf("  --test                 Set test flag\n");
    printf("  --ndscom               Set ndsCom flag\n");
    printf("  --ds-sps <val>          Add SPS dataset entry\n");
    printf("  --ds-dps <val>          Add DPS dataset entry\n");
    printf("  --ds-mv-int <val>       Add MV integer dataset entry\n");
    printf("  --ds-mv-float <val>     Add MV float dataset entry\n");
    printf("  --ds-quality <hex>      Add Quality dataset entry\n\n");
    printf("SCHEDULED CHANGES (use with --publish):\n");
    printf("  --schedule <spec>      spec = time_ms|type|mms_index|value\n\n");
    printf("DATA CHANGES (use with --publish):\n");
    printf("  --sps <idx> <0|1>      Set SPS (boolean) at MMS index\n");
    printf("  --dps <idx> <0-3>      Set DPS (00,01,10,11) at MMS index\n");
    printf("  --mv-int <idx> <val>   Set MV integer at MMS index\n");
    printf("  --mv-float <idx> <val> Set MV float at MMS index\n");
    printf("  --quality <idx> <hex>  Set Quality (13-bit) at MMS index\n");
}

/**
 * @brief Executes PCAP Replay mode - replays packets with original timing.
 * 
 * @details
 * Reads all packets from the PCAP file and transmits them to the network
 * interface while preserving the original inter-packet timing from the capture.
 * 
 * ## Algorithm
 * 1. Open PCAP file
 * 2. For each packet:
 *    - Calculate delay since previous packet
 *    - Sleep for that duration
 *    - Optionally update timestamp to current time
 *    - Transmit packet
 * 3. Repeat for requested iterations
 * 
 * @param[in] pcap_file Path to the PCAP file to replay.
 * @param[in] handle    Open pcap_t handle for the network interface.
 * @param[in] use_current_time If non-zero, update GOOSE 't' field and packet
 *                             timestamp to current system time.
 * @param[in] iterations Number of times to replay the entire PCAP (≥1).
 * @param[in] loop_delay Delay in seconds between replay iterations.
 * 
 * @return 0 on success, 1 on error.
 * 
 * @par Example
 * @code{.c}
 * pcap_t *handle = pcap_open_live(interface, 65536, 1, 1, errbuf);
 * run_replay_mode("capture.pcap", handle, 1, 5, 1.0);
 * // Replays capture.pcap 5 times with current timestamps, 1s between loops
 * @endcode
 */
static int run_replay_mode(
    const char *pcap_file,
    pcap_t *handle,
    int use_current_time,
    int iterations,
    double loop_delay
)
{
    char errbuf[PCAP_ERRBUF_SIZE];

    for (int iter = 0; iter < iterations; iter++) {

        printf("Replay iteration %d / %d\n", iter + 1, iterations);

        pcap_t *pcap = pcap_open_offline(pcap_file, errbuf);
        if (!pcap) {
            printf("Failed to open PCAP: %s\n", errbuf);
            return 1;
        }

        struct pcap_pkthdr *header;
        const u_char *data;
        struct timeval prev_ts = {0};
        int first_packet = 1;

        while (pcap_next_ex(pcap, &header, &data) == 1) {

            /* Preserve inter-packet spacing */
            if (!first_packet) {
                long delta_us =
                    (header->ts.tv_sec  - prev_ts.tv_sec)  * 1000000L +
                    (header->ts.tv_usec - prev_ts.tv_usec);

                if (delta_us > 0)
                    Sleep((DWORD)(delta_us / 1000));
            }

            prev_ts = header->ts;
            first_packet = 0;

            uint8_t *packet = malloc(header->caplen);
            if (!packet) break;
            memcpy(packet, data, header->caplen);

            /* Update times if required */
            if (use_current_time) {
                const uint8_t *pdu;
                size_t pdu_len;

                if (goose_find_pdu(packet, header->caplen, &pdu, &pdu_len) == GOOSE_OK) {
                    GooseFieldRef fields[16];
                    size_t field_count = 16;
                    MmsDataRef mms[64];
                    size_t mms_count = 64;

                    if (goose_parse_pdu(pdu, pdu_len, fields, &field_count, mms, &mms_count) == GOOSE_OK) {
                        for (size_t i = 0; i < field_count; i++) {
                            if (fields[i].id == GOOSE_FID_T) {
                                goose_set_current_time(&fields[i]);
                                break;
                            }
                        }
                    }
                }
                get_now(&header->ts);
            }

            /* Send packet */
            if (pcap_sendpacket(handle, packet, header->caplen) != 0) {
                printf("Failed to send packet\n");
                free(packet);
                break;
            }

            free(packet);
        }

        pcap_close(pcap);

        /* Delay between iterations */
        if (iter < iterations - 1 && loop_delay > 0) {
            Sleep((DWORD)(loop_delay * 1000));
        }
    }

    printf("PCAP replay completed\n");
    return 0;
}

/**
 * @brief Data change specification for GOOSE Publish mode.
 * 
 * @details
 * Defines a single data modification to apply to the GOOSE AllData field
 * before transmission. Multiple changes can be queued and applied in order.
 * 
 * @see run_publish_mode() for how changes are applied
 */
typedef struct {
    int mms_index;      /**< Index in MMS array (-1 = unused/skip this entry) */
    int data_type;      /**< Type: 0=SPS, 1=DPS, 2=MV_INT, 3=MV_FLOAT, 4=Quality */
    int int_value;      /**< Integer value for SPS (0/1), DPS (0-3), MV_INT, Quality */
    float float_value;  /**< Float value for MV_FLOAT type only */
} DataChange;

/** @brief Maximum number of data changes per execution */
#define MAX_DATA_CHANGES 16

/** @brief Dataset entry for custom GOOSE structure */
typedef struct {
    int data_type;      /**< 0=SPS, 1=DPS, 2=MV_INT, 3=MV_FLOAT, 4=Quality */
    int int_value;      /**< Integer value for SPS/DPS/MV_INT/Quality */
    float float_value;  /**< Float value for MV_FLOAT */
} DatasetEntry;

/** @brief Maximum number of dataset entries */
#define MAX_DATASET_ENTRIES 64

/** @brief Schedule entry for time-based changes */
typedef struct {
    int time_ms;
    DataChange change;
} ScheduleEntry;

/** @brief Maximum number of scheduled changes */
#define MAX_SCHEDULE_ENTRIES 256

/** @brief Custom GOOSE structure configuration */
typedef struct {
    int enabled;
    char gocb_ref[128];
    char dat_set[128];
    char go_id[128];
    int conf_rev;
    int ttl_ms;
    int test;
    int ndscom;
    DatasetEntry entries[MAX_DATASET_ENTRIES];
    int entry_count;
} GooseConfig;

/**
 * @brief Executes GOOSE Publish mode with IEC 61850 compliant retransmission.
 * 
 * @details
 * Implements the IEC 61850-8-1 GOOSE retransmission algorithm:
 * 
 * ## Timing Pattern
 * After a state change, GOOSE messages are sent with exponentially
 * increasing intervals until maxInterval is reached:
 * @code
 * t=0      : GOOSE (stNum++, sqNum=0)   ← State change event
 * t=T      : GOOSE (sqNum=1)            ← First retransmission
 * t=T+2T   : GOOSE (sqNum=2)            ← Second (interval doubled)
 * t=T+2T+4T: GOOSE (sqNum=3)            ← Third (interval doubled again)
 * ...
 * t=max    : GOOSE (sqNum=n)            ← Steady state at maxInterval
 * @endcode
 * 
 * ## State Number (stNum) Management
 * - Increments by 1 for each state change event
 * - Represents the "version" of the data
 * 
 * ## Sequence Number (sqNum) Management
 * - Resets to 0 on state change
 * - Increments by 1 on each retransmission
 * - Helps receivers detect missing messages
 * 
 * @param[in] pcap_file       Path to PCAP file containing template GOOSE packet.
 * @param[in] handle          Open pcap_t handle for network interface.
 * @param[in] retrans_time_ms Base retransmission time T in milliseconds.
 * @param[in] max_retrans     Number of retransmissions per state change.
 * @param[in] max_interval_ms Maximum interval cap (steady state) in ms.
 * @param[in] state_changes   Number of state changes to simulate.
 * @param[in] state_delay_s   Delay between state changes in seconds.
 * @param[in] data_changes    Array of data modifications to apply.
 * @param[in] num_data_changes Number of valid entries in data_changes.
 * 
 * @return 0 on success, 1 on error.
 * 
 * @par Example - Basic Publishing
 * @code{.c}
 * DataChange changes[1] = {{0, 0, 1, 0.0f}};  // SPS[0] = TRUE
 * run_publish_mode("template.pcap", handle, 4, 5, 1000, 1, 2.0, changes, 1);
 * // T=4ms, 5 retrans, max=1s, 1 state change, sets SPS[0] to TRUE
 * @endcode
 * 
 * @par Example - Multiple State Changes
 * @code{.c}
 * DataChange changes[2] = {
 *     {0, 0, 1, 0.0f},      // SPS[0] = TRUE
 *     {5, 3, 0, 123.456f}   // MV_FLOAT[5] = 123.456
 * };
 * run_publish_mode("template.pcap", handle, 4, 5, 1000, 3, 5.0, changes, 2);
 * // 3 state changes, 5 seconds apart, each triggers T,2T,4T retransmission
 * @endcode
 */
static int run_publish_mode(
    const char *pcap_file,
    pcap_t *handle,
    int retrans_time_ms,
    int max_retrans,
    int max_interval_ms,
    int state_changes,
    double state_delay_s,
    DataChange *data_changes,
    int num_data_changes,
    const GooseConfig *goose_cfg,
    ScheduleEntry *schedule_entries,
    int schedule_count
)
{
    char errbuf[PCAP_ERRBUF_SIZE];

    /* Open PCAP and read first packet as template */
    pcap_t *pcap = pcap_open_offline(pcap_file, errbuf);
    if (!pcap) {
        printf("PCAP open failed: %s\n", errbuf);
        return 1;
    }

    struct pcap_pkthdr *header;
    const u_char *data;

    if (pcap_next_ex(pcap, &header, &data) != 1) {
        printf("Failed to read packet from PCAP\n");
        pcap_close(pcap);
        return 1;
    }

    /* Copy packet for modification */
    size_t pkt_len = header->caplen;
    uint8_t *packet = malloc(pkt_len);
    if (!packet) {
        printf("Memory allocation failed\n");
        pcap_close(pcap);
        return 1;
    }
    memcpy(packet, data, pkt_len);
    pcap_close(pcap);

    /* If custom structure is enabled, rebuild GOOSE PDU and packet */
    if (goose_cfg && goose_cfg->enabled) {
        const uint8_t *pdu_old = NULL;
        size_t pdu_old_len = 0;

        if (goose_find_pdu(packet, pkt_len, &pdu_old, &pdu_old_len) != GOOSE_OK) {
            printf("No GOOSE PDU found in template packet\n");
            free(packet);
            return 1;
        }

        size_t pdu_offset = (size_t)(pdu_old - packet);
        if (pdu_offset < 8) {
            printf("Invalid GOOSE PDU offset\n");
            free(packet);
            return 1;
        }

        uint8_t *new_pdu = NULL;
        size_t new_pdu_len = 0;
        if (!build_goose_pdu(goose_cfg, &new_pdu, &new_pdu_len)) {
            printf("Failed to build custom GOOSE PDU\n");
            free(packet);
            return 1;
        }

        size_t tail_offset = pdu_offset + pdu_old_len;
        size_t tail_len = (tail_offset < pkt_len) ? (pkt_len - tail_offset) : 0;
        size_t new_pkt_len = pdu_offset + new_pdu_len + tail_len;

        uint8_t *new_packet = (uint8_t *)malloc(new_pkt_len);
        if (!new_packet) {
            printf("Memory allocation failed\n");
            free(new_pdu);
            free(packet);
            return 1;
        }

        memcpy(new_packet, packet, pdu_offset);
        memcpy(new_packet + pdu_offset, new_pdu, new_pdu_len);
        if (tail_len > 0) {
            memcpy(new_packet + pdu_offset + new_pdu_len, packet + tail_offset, tail_len);
        }

        /* Update length field in GOOSE APPID header (2 bytes before reserved fields) */
        size_t len_offset = pdu_offset - 6;
        if (len_offset + 1 < new_pkt_len) {
            uint16_t old_len = (uint16_t)((packet[len_offset] << 8) | packet[len_offset + 1]);
            uint16_t new_len = (uint16_t)(old_len - (uint16_t)pdu_old_len + (uint16_t)new_pdu_len);
            new_packet[len_offset] = (uint8_t)((new_len >> 8) & 0xFF);
            new_packet[len_offset + 1] = (uint8_t)(new_len & 0xFF);
        }

        free(new_pdu);
        free(packet);
        packet = new_packet;
        pkt_len = new_pkt_len;
    }

    /* Parse GOOSE PDU and get field references */
    const uint8_t *pdu;
    size_t pdu_len;

    if (goose_find_pdu(packet, pkt_len, &pdu, &pdu_len) != GOOSE_OK) {
        printf("No GOOSE PDU found in packet\n");
        free(packet);
        return 1;
    }

    GooseFieldRef fields[16];
    size_t field_count = 16;
    MmsDataRef mms[128];
    size_t mms_count = 128;

    if (goose_parse_pdu(pdu, pdu_len, fields, &field_count, mms, &mms_count) != GOOSE_OK) {
        printf("Failed to parse GOOSE PDU\n");
        free(packet);
        return 1;
    }

    /* Find field references */
    GooseFieldRef *f_stnum = NULL;
    GooseFieldRef *f_sqnum = NULL;
    GooseFieldRef *f_t = NULL;

    for (size_t i = 0; i < field_count; i++) {
        switch (fields[i].id) {
            case GOOSE_FID_STNUM: f_stnum = &fields[i]; break;
            case GOOSE_FID_SQNUM: f_sqnum = &fields[i]; break;
            case GOOSE_FID_T:     f_t = &fields[i];     break;
            default: break;
        }
    }

    if (!f_stnum || !f_sqnum || !f_t) {
        printf("Warning: Missing stNum/sqNum/t fields\n");
    }

    /* Print MMS data structure info */
    printf("Found %zu MMS data elements in allData\n", mms_count);
    for (size_t i = 0; i < mms_count && i < 10; i++) {
        printf("  [%zu] type=%d, len=%zu\n", i, mms[i].type, mms[i].value_len);
    }

    /* GOOSE Publishing Loop */
    uint32_t stnum = 1;
    uint32_t sqnum = 0;

    printf("GOOSE Publish Mode (T=%dms, R=%d, max=%dms, changes=%d)\n",
           retrans_time_ms, max_retrans, max_interval_ms, num_data_changes);

    /* If schedules are provided, drive changes by schedule times */
    if (schedule_count > 0) {
        LARGE_INTEGER freq, start;
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&start);

        /* Sort schedule entries by time_ms (simple bubble for small n) */
        for (int i = 0; i < schedule_count - 1; i++) {
            for (int j = 0; j < schedule_count - i - 1; j++) {
                if (schedule_entries[j].time_ms > schedule_entries[j + 1].time_ms) {
                    ScheduleEntry tmp = schedule_entries[j];
                    schedule_entries[j] = schedule_entries[j + 1];
                    schedule_entries[j + 1] = tmp;
                }
            }
        }

        int idx = 0;
        while (idx < schedule_count) {
            int current_time = schedule_entries[idx].time_ms;

            /* Wait until scheduled time */
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            double elapsed_ms = (double)(now.QuadPart - start.QuadPart) * 1000.0 / (double)freq.QuadPart;
            double remaining = (double)current_time - elapsed_ms;
            if (remaining > 0) {
                sleep_precise_ms(remaining);
            }

            /* Apply all changes at this time */
            while (idx < schedule_count && schedule_entries[idx].time_ms == current_time) {
                DataChange *change = &schedule_entries[idx].change;
                if (change->mms_index >= 0 && change->mms_index < (int)mms_count) {
                    MmsDataRef *m = &mms[change->mms_index];
                    switch (change->data_type) {
                        case 0:
                            update_mms_boolean(m, change->int_value);
                            break;
                        case 1:
                            update_mms_bitstring(m, (uint16_t)(change->int_value << 14), 2);
                            break;
                        case 2:
                            update_mms_integer(m, change->int_value);
                            break;
                        case 3:
                            update_mms_float(m, change->float_value);
                            break;
                        case 4:
                            update_mms_bitstring(m, (uint16_t)(change->int_value << 3), 13);
                            break;
                    }
                }
                idx++;
            }

            /* Reset sqNum for new state */
            sqnum = 0;

            /* IEC 61850 retransmission: T, 2T, 4T... */
            int current_interval = retrans_time_ms;
            for (int rep = 0; rep < max_retrans; rep++) {
                if (f_stnum) update_stnum(f_stnum, stnum);
                if (f_sqnum) update_sqnum(f_sqnum, sqnum);
                if (f_t) goose_set_current_time(f_t);

                if (pcap_sendpacket(handle, packet, (int)pkt_len) != 0) {
                    printf("Failed to send packet: %s\n", pcap_geterr(handle));
                    break;
                }

                sqnum++;
                if (rep < max_retrans - 1) {
                    sleep_precise_ms(current_interval);
                    current_interval *= 2;
                    if (current_interval > max_interval_ms) current_interval = max_interval_ms;
                }
            }

            stnum++;
        }

        free(packet);
        printf("GOOSE publish completed\n");
        return 0;
    }

    for (int state = 0; state < state_changes; state++) {

        printf("State change %d/%d (stNum=%u)\n", state + 1, state_changes, stnum);

        /* Apply data changes for this state */
        for (int dc = 0; dc < num_data_changes; dc++) {
            DataChange *change = &data_changes[dc];
            if (change->mms_index < 0 || change->mms_index >= (int)mms_count)
                continue;
            
            MmsDataRef *m = &mms[change->mms_index];
            
            switch (change->data_type) {
                case 0: /* SPS - Boolean */
                    update_mms_boolean(m, change->int_value);
                    printf("  Updated MMS[%d] SPS = %d\n", change->mms_index, change->int_value);
                    break;
                case 1: /* DPS - 2-bit BitString */
                    update_mms_bitstring(m, (uint16_t)(change->int_value << 14), 2);
                    printf("  Updated MMS[%d] DPS = %d\n", change->mms_index, change->int_value);
                    break;
                case 2: /* MV Integer */
                    update_mms_integer(m, change->int_value);
                    printf("  Updated MMS[%d] MV_INT = %d\n", change->mms_index, change->int_value);
                    break;
                case 3: /* MV Float */
                    update_mms_float(m, change->float_value);
                    printf("  Updated MMS[%d] MV_FLOAT = %.2f\n", change->mms_index, change->float_value);
                    break;
                case 4: /* Quality - 13-bit BitString */
                    update_mms_bitstring(m, (uint16_t)(change->int_value << 3), 13);
                    printf("  Updated MMS[%d] Quality = 0x%04X\n", change->mms_index, change->int_value);
                    break;
            }
        }

        /* Reset sqNum for new state */
        sqnum = 0;

        /* IEC 61850 retransmission: T, 2T, 4T... */
        int current_interval = retrans_time_ms;

        for (int rep = 0; rep < max_retrans; rep++) {

            /* Update fields */
            if (f_stnum) update_stnum(f_stnum, stnum);
            if (f_sqnum) update_sqnum(f_sqnum, sqnum);
            if (f_t) goose_set_current_time(f_t);

            /* Send packet */
            if (pcap_sendpacket(handle, packet, (int)pkt_len) != 0) {
                printf("Failed to send packet: %s\n", pcap_geterr(handle));
                break;
            }

            printf("  Sent sqNum=%u, next interval=%dms\n", sqnum, current_interval);

            sqnum++;

            /* Wait before next retransmission */
            if (rep < max_retrans - 1) {
                sleep_precise_ms(current_interval);

                /* Double the interval (exponential backoff) */
                current_interval *= 2;
                if (current_interval > max_interval_ms) {
                    current_interval = max_interval_ms;
                }
            }
        }

        /* Increment state number for next state change */
        stnum++;

        /* Delay before next state change */
        if (state < state_changes - 1 && state_delay_s > 0) {
            printf("Waiting %.1fs before next state change...\n", state_delay_s);
            Sleep((DWORD)(state_delay_s * 1000));
        }
    }

    free(packet);
    printf("GOOSE publish completed\n");
    return 0;
}

/**
 * @brief Main entry point for GOOSE PCAP Replay & Publisher tool.
 * 
 * @details
 * Parses command-line arguments and dispatches to the appropriate mode:
 * - **Replay Mode** (default): Replays PCAP file with timing preservation
 * - **Publish Mode** (--publish): IEC 61850 compliant GOOSE publishing
 * 
 * ## Command-Line Arguments
 * 
 * | Argument | Mode | Description | Default |
 * |----------|------|-------------|---------|
 * | `--publish` | N/A | Enable publish mode | replay |
 * | `--current-time` | Replay | Use current timestamps | original |
 * | `--iterations N` | Replay | Repeat N times | 1 |
 * | `--delay S` | Replay | Seconds between loops | 0 |
 * | `--retrans-time MS` | Publish | Base time T | 4 |
 * | `--max-retrans N` | Publish | Retransmissions | 5 |
 * | `--max-interval MS` | Publish | Steady state interval | 1000 |
 * | `--state-changes N` | Publish | Number of events | 1 |
 * | `--state-delay S` | Publish | Seconds between events | 2.0 |
 * | `--sps IDX VAL` | Publish | Set SPS at index | - |
 * | `--dps IDX VAL` | Publish | Set DPS at index | - |
 * | `--mv-int IDX VAL` | Publish | Set MV int at index | - |
 * | `--mv-float IDX VAL` | Publish | Set MV float at index | - |
 * | `--quality IDX HEX` | Publish | Set Quality at index | - |
 * 
 * @param[in] argc Argument count (must be ≥ 2 for PCAP file).
 * @param[in] argv Argument vector. argv[1] = PCAP file path.
 * 
 * @return 0 on success, 1 on error or invalid arguments.
 * 
 * @par Example - Replay with current time
 * @code{.sh}
 * pcap_sendqueue capture.pcap --current-time --iterations 5
 * @endcode
 * 
 * @par Example - Publish with data changes
 * @code{.sh}
 * pcap_sendqueue template.pcap --publish --sps 0 1 --mv-float 5 123.45
 * @endcode
 */
int main(int argc, char *argv[])
{
    if (argc < 2) {
        print_usage();
        return 1;
    }

    /* Parse arguments */
    int publish_mode = 0;
    int use_current_time = 0;
    int iterations = 1;
    double loop_delay = 0.0;

    /* Publish mode options */
    int retrans_time_ms = 4;
    int max_retrans = 5;
    int max_interval_ms = 1000;
    int state_changes = 1;
    double state_delay_s = 2.0;

    /* Data changes */
    DataChange data_changes[MAX_DATA_CHANGES];
    int num_data_changes = 0;
    memset(data_changes, 0, sizeof(data_changes));
    for (int i = 0; i < MAX_DATA_CHANGES; i++) {
        data_changes[i].mms_index = -1;
    }

    /* Custom GOOSE structure config */
    GooseConfig goose_cfg;
    memset(&goose_cfg, 0, sizeof(goose_cfg));
    goose_cfg.enabled = 0;
    goose_cfg.conf_rev = 1;
    goose_cfg.ttl_ms = 1000;
    goose_cfg.entry_count = 0;

    /* Scheduled changes */
    ScheduleEntry schedule_entries[MAX_SCHEDULE_ENTRIES];
    int schedule_count = 0;
    memset(schedule_entries, 0, sizeof(schedule_entries));

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--publish") == 0) {
            publish_mode = 1;
        } else if (strcmp(argv[i], "--current-time") == 0) {
            use_current_time = 1;
        } else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--delay") == 0 && i + 1 < argc) {
            loop_delay = atof(argv[++i]);
        } else if (strcmp(argv[i], "--retrans-time") == 0 && i + 1 < argc) {
            retrans_time_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-retrans") == 0 && i + 1 < argc) {
            max_retrans = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-interval") == 0 && i + 1 < argc) {
            max_interval_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--state-changes") == 0 && i + 1 < argc) {
            state_changes = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--state-delay") == 0 && i + 1 < argc) {
            state_delay_s = atof(argv[++i]);
        }
        /* Custom GOOSE structure */
        else if (strcmp(argv[i], "--custom-structure") == 0) {
            goose_cfg.enabled = 1;
        } else if (strcmp(argv[i], "--gocb-ref") == 0 && i + 1 < argc) {
            goose_cfg.enabled = 1;
            strncpy(goose_cfg.gocb_ref, argv[++i], sizeof(goose_cfg.gocb_ref) - 1);
            goose_cfg.gocb_ref[sizeof(goose_cfg.gocb_ref) - 1] = '\0';
        } else if (strcmp(argv[i], "--dat-set") == 0 && i + 1 < argc) {
            goose_cfg.enabled = 1;
            strncpy(goose_cfg.dat_set, argv[++i], sizeof(goose_cfg.dat_set) - 1);
            goose_cfg.dat_set[sizeof(goose_cfg.dat_set) - 1] = '\0';
        } else if (strcmp(argv[i], "--go-id") == 0 && i + 1 < argc) {
            goose_cfg.enabled = 1;
            strncpy(goose_cfg.go_id, argv[++i], sizeof(goose_cfg.go_id) - 1);
            goose_cfg.go_id[sizeof(goose_cfg.go_id) - 1] = '\0';
        } else if (strcmp(argv[i], "--conf-rev") == 0 && i + 1 < argc) {
            goose_cfg.enabled = 1;
            goose_cfg.conf_rev = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            goose_cfg.enabled = 1;
            goose_cfg.ttl_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--test") == 0) {
            goose_cfg.enabled = 1;
            goose_cfg.test = 1;
        } else if (strcmp(argv[i], "--ndscom") == 0) {
            goose_cfg.enabled = 1;
            goose_cfg.ndscom = 1;
        }
        /* Dataset entries for custom structure */
        else if (strcmp(argv[i], "--ds-sps") == 0 && i + 1 < argc) {
            if (goose_cfg.entry_count < MAX_DATASET_ENTRIES) {
                goose_cfg.entries[goose_cfg.entry_count].data_type = 0;
                goose_cfg.entries[goose_cfg.entry_count].int_value = atoi(argv[++i]);
                goose_cfg.entry_count++;
            }
        } else if (strcmp(argv[i], "--ds-dps") == 0 && i + 1 < argc) {
            if (goose_cfg.entry_count < MAX_DATASET_ENTRIES) {
                goose_cfg.entries[goose_cfg.entry_count].data_type = 1;
                goose_cfg.entries[goose_cfg.entry_count].int_value = atoi(argv[++i]);
                goose_cfg.entry_count++;
            }
        } else if (strcmp(argv[i], "--ds-mv-int") == 0 && i + 1 < argc) {
            if (goose_cfg.entry_count < MAX_DATASET_ENTRIES) {
                goose_cfg.entries[goose_cfg.entry_count].data_type = 2;
                goose_cfg.entries[goose_cfg.entry_count].int_value = atoi(argv[++i]);
                goose_cfg.entry_count++;
            }
        } else if (strcmp(argv[i], "--ds-mv-float") == 0 && i + 1 < argc) {
            if (goose_cfg.entry_count < MAX_DATASET_ENTRIES) {
                goose_cfg.entries[goose_cfg.entry_count].data_type = 3;
                goose_cfg.entries[goose_cfg.entry_count].float_value = (float)atof(argv[++i]);
                goose_cfg.entry_count++;
            }
        } else if (strcmp(argv[i], "--ds-quality") == 0 && i + 1 < argc) {
            if (goose_cfg.entry_count < MAX_DATASET_ENTRIES) {
                goose_cfg.entries[goose_cfg.entry_count].data_type = 4;
                goose_cfg.entries[goose_cfg.entry_count].int_value = (int)strtol(argv[++i], NULL, 0);
                goose_cfg.entry_count++;
            }
        }
        /* Schedule entry: time_ms|type|mms_index|value */
        else if (strcmp(argv[i], "--schedule") == 0 && i + 1 < argc) {
            if (schedule_count < MAX_SCHEDULE_ENTRIES) {
                char buf[256];
                strncpy(buf, argv[++i], sizeof(buf) - 1);
                buf[sizeof(buf) - 1] = '\0';

                char *time_s = strtok(buf, "|");
                char *type_s = strtok(NULL, "|");
                char *idx_s = strtok(NULL, "|");
                char *val_s = strtok(NULL, "|");

                if (time_s && type_s && idx_s && val_s) {
                    ScheduleEntry *se = &schedule_entries[schedule_count];
                    se->time_ms = atoi(time_s);
                    se->change.mms_index = atoi(idx_s);

                    if (strcmp(type_s, "sps") == 0) {
                        se->change.data_type = 0;
                        se->change.int_value = atoi(val_s);
                    } else if (strcmp(type_s, "dps") == 0) {
                        se->change.data_type = 1;
                        se->change.int_value = atoi(val_s);
                    } else if (strcmp(type_s, "mv-int") == 0) {
                        se->change.data_type = 2;
                        se->change.int_value = atoi(val_s);
                    } else if (strcmp(type_s, "mv-float") == 0) {
                        se->change.data_type = 3;
                        se->change.float_value = (float)atof(val_s);
                    } else if (strcmp(type_s, "quality") == 0) {
                        se->change.data_type = 4;
                        se->change.int_value = (int)strtol(val_s, NULL, 0);
                    } else {
                        se->change.data_type = -1;
                    }

                    if (se->change.data_type >= 0) {
                        schedule_count++;
                    }
                }
            }
        }
        /* Data change arguments: --sps <idx> <val>, --dps <idx> <val>, etc. */
        else if (strcmp(argv[i], "--sps") == 0 && i + 2 < argc) {
            if (num_data_changes < MAX_DATA_CHANGES) {
                data_changes[num_data_changes].mms_index = atoi(argv[++i]);
                data_changes[num_data_changes].data_type = 0;
                data_changes[num_data_changes].int_value = atoi(argv[++i]);
                num_data_changes++;
            }
        } else if (strcmp(argv[i], "--dps") == 0 && i + 2 < argc) {
            if (num_data_changes < MAX_DATA_CHANGES) {
                data_changes[num_data_changes].mms_index = atoi(argv[++i]);
                data_changes[num_data_changes].data_type = 1;
                data_changes[num_data_changes].int_value = atoi(argv[++i]);
                num_data_changes++;
            }
        } else if (strcmp(argv[i], "--mv-int") == 0 && i + 2 < argc) {
            if (num_data_changes < MAX_DATA_CHANGES) {
                data_changes[num_data_changes].mms_index = atoi(argv[++i]);
                data_changes[num_data_changes].data_type = 2;
                data_changes[num_data_changes].int_value = atoi(argv[++i]);
                num_data_changes++;
            }
        } else if (strcmp(argv[i], "--mv-float") == 0 && i + 2 < argc) {
            if (num_data_changes < MAX_DATA_CHANGES) {
                data_changes[num_data_changes].mms_index = atoi(argv[++i]);
                data_changes[num_data_changes].data_type = 3;
                data_changes[num_data_changes].float_value = (float)atof(argv[++i]);
                num_data_changes++;
            }
        } else if (strcmp(argv[i], "--quality") == 0 && i + 2 < argc) {
            if (num_data_changes < MAX_DATA_CHANGES) {
                data_changes[num_data_changes].mms_index = atoi(argv[++i]);
                data_changes[num_data_changes].data_type = 4;
                data_changes[num_data_changes].int_value = (int)strtol(argv[++i], NULL, 0);
                num_data_changes++;
            }
        }
    }

    /* Validate */
    if (iterations < 1) iterations = 1;
    if (retrans_time_ms < 1) retrans_time_ms = 1;
    if (max_retrans < 1) max_retrans = 1;
    if (max_interval_ms < 1) max_interval_ms = 1000;
    if (state_changes < 1) state_changes = 1;

    if (goose_cfg.enabled) {
        if (goose_cfg.gocb_ref[0] == '\0' || goose_cfg.dat_set[0] == '\0') {
            printf("Custom structure requires gocbRef and datSet\n");
            return 1;
        }
        if (goose_cfg.entry_count < 1) {
            printf("Custom structure requires at least one dataset entry\n");
            return 1;
        }
    }

    char errbuf[PCAP_ERRBUF_SIZE];

    /* Find network interface */
    pcap_if_t *alldevs;
    if (pcap_findalldevs(&alldevs, errbuf) == -1 || !alldevs) {
        printf("No interfaces found: %s\n", errbuf);
        return 1;
    }

    printf("Using interface: %s\n", alldevs->name);

    /* Open live handle */
    pcap_t *handle = pcap_open_live(
        alldevs->name,
        65536,
        1,
        1,
        errbuf
    );

    if (!handle) {
        printf("pcap_open_live failed: %s\n", errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    }

    int result;

    if (publish_mode) {
        result = run_publish_mode(
            argv[1], handle,
            retrans_time_ms, max_retrans, max_interval_ms,
            state_changes, state_delay_s,
            data_changes, num_data_changes,
            goose_cfg.enabled ? &goose_cfg : NULL,
            schedule_entries, schedule_count
        );
    } else {
        result = run_replay_mode(
            argv[1], handle,
            use_current_time, iterations, loop_delay
        );
    }

    /* Cleanup */
    pcap_close(handle);
    pcap_freealldevs(alldevs);

    return result;
}

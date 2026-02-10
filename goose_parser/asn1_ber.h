/* asn1_ber.h */
/**
 * @file asn1_ber.h
 * @brief Minimal ASN.1 BER TLV Reader for IEC 61850 GOOSE/MMS
 *
 * @details
 * This module provides a lightweight, zero-copy implementation of ASN.1 BER
 * (Basic Encoding Rules) decoding. It is specifically designed for parsing
 * IEC 61850 GOOSE PDUs and MMS Data structures.
 *
 * ## Key Features
 * - **Zero-copy**: All pointers reference the original buffer directly
 * - **No malloc**: Suitable for embedded systems with no heap
 * - **Minimal footprint**: Only implements what's needed for GOOSE
 * - **Safe iteration**: Bounds checking on all operations
 *
 * ## Supported BER Features
 * - Tag decoding: short form (1 byte) and high-tag-number form (multi-byte)
 * - Length decoding: short form (1 byte) and long form (multi-byte definite)
 * - All ASN.1 classes: UNIVERSAL, APPLICATION, CONTEXT, PRIVATE
 * - Constructed vs primitive distinction
 *
 * ## Not Supported
 * - Indefinite length encoding (not used in IEC 61850)
 * - BER encoding (only decoding)
 * - DER/CER specific rules (not needed for GOOSE)
 *
 * ## BER TLV Structure
 * @code
 * ┌─────────────┬─────────────┬─────────────────────────┐
 * │    Tag      │   Length    │         Value           │
 * │  (1-5 bytes)│ (1-n bytes) │    (length bytes)       │
 * └─────────────┴─────────────┴─────────────────────────┘
 *
 * Tag byte structure:
 * ┌───┬───┬───┬───┬───┬───┬───┬───┐
 * │ 7 │ 6 │ 5 │ 4 │ 3 │ 2 │ 1 │ 0 │
 * ├───┴───┼───┼───┴───┴───┴───┴───┤
 * │ Class │P/C│    Tag Number     │
 * └───────┴───┴───────────────────┘
 * Class: 00=UNIVERSAL, 01=APPLICATION, 10=CONTEXT, 11=PRIVATE
 * P/C:   0=Primitive, 1=Constructed
 * @endcode
 *
 * ## Usage Example
 * @code{.c}
 * #include "asn1_ber.h"
 *
 * uint8_t buf[] = {0x61, 0x05, 0x80, 0x03, 'A', 'B', 'C'};  // APPLICATION 1
 * size_t off = 0;
 * BerTlv tlv;
 *
 * if (ber_next_tlv(buf, sizeof(buf), &off, &tlv)) {
 *     printf("Tag class: %d\n", tlv.tag.cls);        // 1 (APPLICATION)
 *     printf("Constructed: %d\n", tlv.tag.constructed); // 1
 *     printf("Tag number: %d\n", tlv.tag.number);    // 1
 *     printf("Value length: %zu\n", tlv.value_len);  // 5
 * }
 * @endcode
 *
 * @author GOOSE Publisher Team
 * @version 2.0.0
 * @see goose_parser.h for GOOSE-specific parsing
 * @see ITU-T X.690 for BER specification
 *
 * @section ber_flow Decoding Flow (Graphviz)
 * \dot
 * digraph BERFlow {
 *     rankdir=LR;
 *     node [shape=box, style="rounded,filled", fillcolor="#eef5ff"];
 *     start [label="ber_next_tlv entry", URL="\ref ber_next_tlv", tooltip="Public iterator entry point"];
 *     tag [label="ber_read_tag", URL="\ref ber_read_tag", tooltip="Decode class/number"];
 *     taghi [label="High-tag loop", tooltip="Shift + accumulate base-128"];
 *     len [label="ber_read_length", URL="\ref ber_read_length", tooltip="Decode definite length"];
 *     shortlen [label="Short form", tooltip="Single-octet length"];
 *     longlen [label="Long form", tooltip="n-byte length with bounds"];
 *     guard [label="Has value bytes?\n(off + len <= buf)"];
 *     emit [label="Populate BerTlv\n(tag/value pointers)", URL="\ref ber_next_tlv", tooltip="Fill caller struct"];
 *     error [label="Return 0", shape=octagon, fillcolor="#ffecec", tooltip="Failure bubbles up"];
 *     start -> tag;
 *     tag -> taghi [label=">1 octet", style=dashed];
 *     tag -> len;
 *     taghi -> len;
 *     len -> shortlen [label="bit7=0"];
 *     len -> longlen [label="bit7=1"];
 *     shortlen -> guard;
 *     longlen -> guard;
 *     guard -> emit [label="Yes"];
 *     guard -> error [label="No"];
 *     taghi -> error [label=">5 octets", style=dotted];
 *     longlen -> error [label="overflow", style=dotted];
 * }
 * \enddot
 */

#ifndef ASN1_BER_H
#define ASN1_BER_H

#include <stdint.h>
#include <stddef.h>

/**
 * @brief ASN.1 tag class enumeration.
 *
 * @details
 * The class is encoded in bits 7-6 of the first tag octet.
 *
 * | Class | Bits 7-6 | Description |
 * |-------|----------|-------------|
 * | UNIVERSAL | 00 | Standard ASN.1 types (INTEGER, BOOLEAN, etc.) |
 * | APPLICATION | 01 | Application-specific (GOOSE PDU uses 0x61) |
 * | CONTEXT | 10 | Context-specific within a SEQUENCE |
 * | PRIVATE | 11 | Private/proprietary use |
 */
typedef enum
{
    ASN1_CLASS_UNIVERSAL   = 0, /**< Standard ASN.1 types (0x00-0x1F) */
    ASN1_CLASS_APPLICATION = 1, /**< Application-defined (e.g., GOOSE 0x61) */
    ASN1_CLASS_CONTEXT     = 2, /**< Context-specific tags (0x80-0xBF) */
    ASN1_CLASS_PRIVATE     = 3  /**< Private/proprietary use (0xC0-0xFF) */
} Asn1Class;

/**
 * @brief Decoded BER tag information.
 *
 * @details
 * This structure contains all information extracted from the tag octets
 * of a BER TLV element.
 *
 * ## Tag Byte Encoding
 * @code
 * First byte: [CC][P][NNNNN]
 *   CC    = Class (2 bits)
 *   P     = Primitive(0) / Constructed(1)
 *   NNNNN = Tag number (5 bits, or 0x1F for high-tag-number form)
 * @endcode
 *
 * ## High-Tag-Number Form
 * When tag number > 30, the first byte has NNNNN=0x1F (all ones) and
 * subsequent bytes encode the actual tag number in base-128 with
 * continuation bits.
 */
typedef struct
{
    Asn1Class cls;          /**< ASN.1 class: UNIVERSAL, APPLICATION, CONTEXT, PRIVATE */
    uint8_t   constructed;  /**< 1 if constructed (contains nested TLVs), 0 if primitive */
    uint32_t  number;       /**< Tag number (0-0x1FFFFFFF for high-tag form) */
    uint8_t   first_octet;  /**< Original first tag byte (useful for MMS type mapping) */
    uint8_t   encoded_len;  /**< Number of bytes used for the tag field (1-5) */
} BerTag;

/**
 * @brief Complete BER TLV (Tag-Length-Value) element.
 *
 * @details
 * This structure provides both metadata and direct pointers into the
 * original buffer. All pointers are zero-copy references.
 *
 * ## Memory Layout
 * @code
 * Buffer:  [...][Tag][Length][Value bytes...][...]
 *               ^                ^
 *               |                |
 *          tlv ─┘           value┘
 *
 * tlv_len = (tag_bytes) + (length_bytes) + (value_len)
 * @endcode
 *
 * @warning Pointers are only valid while the original buffer is unchanged.
 */
typedef struct
{
    BerTag         tag;       /**< Decoded tag information */
    const uint8_t *tlv;       /**< Pointer to first Tag octet in buffer */
    size_t         tlv_len;   /**< Total TLV length in bytes (Tag+Length+Value) */
    const uint8_t *value;     /**< Pointer to first Value byte (zero-copy) */
    size_t         value_len; /**< Length of Value in bytes */
} BerTlv;

/**
 * @brief Decodes a BER tag from a buffer.
 *
 * @details
 * Low-level function to decode just the tag portion of a TLV.
 * Handles both short form (tag number < 31) and high-tag-number form.
 *
 * ## Short Form (tag number 0-30)
 * Single byte: bits 7-6 = class, bit 5 = constructed, bits 4-0 = tag number
 *
 * ## High-Tag-Number Form (tag number ≥ 31)
 * First byte has bits 4-0 = 0x1F (all ones). Subsequent bytes encode the
 * tag number in base-128 with bit 7 as continuation flag.
 *
 * @param[in]     buf   Input buffer containing BER data.
 * @param[in]     len   Total buffer length in bytes.
 * @param[in,out] p_off In: offset to start of tag. Out: offset after tag.
 * @param[out]    out   Pointer to store decoded BerTag.
 *
 * @return 1 on success, 0 on error (truncated, malformed, or NULL inputs).
 *
 * @par Example
 * @code{.c}
 * uint8_t buf[] = {0x61, 0x03, 0x01, 0x02, 0x03};  // APPLICATION 1
 * size_t off = 0;
 * BerTag tag;
 *
 * if (ber_read_tag(buf, sizeof(buf), &off, &tag)) {
 *     printf("Class: %d\n", tag.cls);         // 1 (APPLICATION)
 *     printf("Constructed: %d\n", tag.constructed); // 1
 *     printf("Number: %u\n", tag.number);     // 1
 *     printf("Off now: %zu\n", off);          // 1 (after tag byte)
 * }
 * @endcode
 */
int ber_read_tag(const uint8_t *buf, size_t len, size_t *p_off, BerTag *out);

/**
 * @brief Decodes a BER length from a buffer.
 *
 * @details
 * Low-level function to decode just the length portion of a TLV.
 * Supports definite length in both short and long forms.
 *
 * ## Short Form (length 0-127)
 * Single byte with bit 7 = 0. Bits 6-0 contain the length directly.
 *
 * ## Long Form (length ≥ 128)
 * First byte: bit 7 = 1, bits 6-0 = number of subsequent length bytes (N).
 * Following N bytes contain the length in big-endian format.
 *
 * ## Indefinite Length (NOT SUPPORTED)
 * First byte = 0x80 indicates indefinite length. This is rejected because
 * IEC 61850 does not use indefinite length encoding.
 *
 * @param[in]     buf    Input buffer containing BER data.
 * @param[in]     len    Total buffer length in bytes.
 * @param[in,out] p_off  In: offset to start of length. Out: offset after length.
 * @param[out]    outlen Pointer to store decoded length value.
 *
 * @return 1 on success, 0 on error (truncated, indefinite, overflow, NULL).
 *
 * @par Example - Short Form
 * @code{.c}
 * uint8_t buf[] = {0x05, ...};  // Length = 5
 * size_t off = 0, length;
 * ber_read_length(buf, sizeof(buf), &off, &length);  // length = 5, off = 1
 * @endcode
 *
 * @par Example - Long Form
 * @code{.c}
 * uint8_t buf[] = {0x82, 0x01, 0x00, ...};  // Length = 256 (0x0100)
 * size_t off = 0, length;
 * ber_read_length(buf, sizeof(buf), &off, &length);  // length = 256, off = 3
 * @endcode
 */
int ber_read_length(const uint8_t *buf, size_t len, size_t *p_off, size_t *outlen);

/**
 * @brief Reads the next complete BER TLV (Tag-Length-Value) from a buffer.
 *
 * @details
 * This is the main public function for iterating through BER-encoded data.
 * It combines tag and length decoding, then validates that sufficient
 * value bytes are available in the buffer.
 *
 * ## Usage Pattern - Iterate All TLVs
 * @code{.c}
 * uint8_t buf[...];  // Buffer containing BER TLVs
 * size_t buf_len = ...;
 * size_t off = 0;
 * BerTlv tlv;
 *
 * while (off < buf_len && ber_next_tlv(buf, buf_len, &off, &tlv)) {
 *     printf("Found TLV: tag=%02X, len=%zu\n", tlv.tag.first_octet, tlv.value_len);
 *
 *     // For constructed TLVs, recurse into children
 *     if (tlv.tag.constructed) {
 *         size_t inner_off = 0;
 *         BerTlv child;
 *         while (ber_next_tlv(tlv.value, tlv.value_len, &inner_off, &child)) {
 *             // Process child TLV
 *         }
 *     }
 * }
 * @endcode
 *
 * @param[in]     buf   Input buffer containing BER data.
 * @param[in]     len   Total buffer length in bytes.
 * @param[in,out] p_off In: current offset. Out: offset after this TLV.
 * @param[out]    out   Pointer to BerTlv to populate with results.
 *
 * @return 1 on success, 0 on error (truncated TLV, malformed, NULL inputs).
 *
 * @par Example - Single TLV
 * @code{.c}
 * // CONTEXT [0] containing "ABC"
 * uint8_t buf[] = {0x80, 0x03, 'A', 'B', 'C'};
 * size_t off = 0;
 * BerTlv tlv;
 *
 * if (ber_next_tlv(buf, sizeof(buf), &off, &tlv)) {
 *     printf("Tag: %02X (CONTEXT %u)\n", tlv.tag.first_octet, tlv.tag.number);
 *     printf("Value: %.*s\n", (int)tlv.value_len, tlv.value);
 *     printf("TLV total: %zu bytes\n", tlv.tlv_len);  // 5
 * }
 * @endcode
 */
int ber_next_tlv(const uint8_t *buf, size_t len, size_t *p_off, BerTlv *out);

#endif /* ASN1_BER_H */

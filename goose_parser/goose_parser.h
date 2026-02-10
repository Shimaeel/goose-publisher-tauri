/* goose_parser.h */
/**
 * @file goose_parser.h
 * @brief GOOSE ASN.1/BER Parser for IEC 61850 Applications
 *
 * @details
 * This module provides a zero-copy, allocation-free parser for GOOSE PDUs
 * as defined in IEC 61850-8-1. It extracts both top-level GOOSE fields and
 * nested MMS Data elements from the allData field.
 *
 * ## Key Features
 * - **Zero-copy**: All references point directly into the input buffer
 * - **No malloc**: Fixed-size arrays provided by caller
 * - **Pure C99**: Portable across embedded and desktop platforms
 * - **Recursive MMS**: Handles nested ARRAY/STRUCTURE elements
 *
 * ## GOOSE PDU Structure (IEC 61850-8-1)
 * @code
 * goosePdu ::= [APPLICATION 1] IMPLICIT SEQUENCE {
 *     gocbRef            [0] VisibleString,
 *     timeAllowedToLive  [1] INTEGER,
 *     datSet             [2] VisibleString,
 *     goID               [3] VisibleString OPTIONAL,
 *     t                  [4] UtcTime,
 *     stNum              [5] INTEGER,
 *     sqNum              [6] INTEGER,
 *     test               [7] BOOLEAN DEFAULT FALSE,
 *     confRev            [8] INTEGER,
 *     ndsCom             [9] BOOLEAN DEFAULT FALSE,
 *     numDatSetEntries   [10] INTEGER,
 *     allData            [11] Data-sequence
 * }
 * @endcode
 *
 * ## Usage Example
 * @code{.c}
 * #include "goose_parser.h"
 *
 * uint8_t frame[1500];  // Ethernet frame with GOOSE
 * size_t frame_len;
 *
 * // Find GOOSE PDU in frame (after Ethernet + APPID headers)
 * const uint8_t *pdu;
 * size_t pdu_len;
 * if (goose_find_pdu(frame, frame_len, &pdu, &pdu_len) != GOOSE_OK) {
 *     return -1;  // Not a GOOSE frame
 * }
 *
 * // Parse PDU and extract fields
 * GooseFieldRef fields[16];
 * size_t field_count = 16;
 * MmsDataRef mms[64];
 * size_t mms_count = 64;
 *
 * if (goose_parse_pdu(pdu, pdu_len, fields, &field_count, mms, &mms_count) == GOOSE_OK) {
 *     for (size_t i = 0; i < field_count; i++) {
 *         printf("%s: %zu bytes\n", goose_field_name(fields[i].id), fields[i].value_len);
 *     }
 * }
 * @endcode
 *
 * @author GOOSE Publisher Team
 * @version 2.0.0
 * @see IEC 61850-8-1:2011 for protocol specification
 * @see asn1_ber.h for low-level BER decoding
 *
 * @section goose_pipeline Parsing Pipeline (Graphviz)
 * \dot
 * digraph GoosePipeline {
 *     rankdir=LR;
 *     node [shape=box, style="rounded,filled", fillcolor="#eef5ff"];
 *     subgraph cluster_ingress {
 *         label="Ingress";
 *         style="rounded,dashed";
 *         detect [label="goose_find_pdu\n(scan frame)", URL="\ref goose_find_pdu", tooltip="Locate APPLICATION 1 TLV inside raw buffer"];
 *     }
 *     goose [label="goose_parse_pdu\niterate fields", URL="\ref goose_parse_pdu", tooltip="Top-level BER walker"];
 *     verify [label="Check 0x61 + constructed", tooltip="Reject non-GOOSE PDUs"];
 *     loop [label="for each context tag", tooltip="Map [0..11] to GooseFieldRef"];
 *     capacity [label="Capacity guard", tooltip="GOOSE_ERR_TOO_MANY_*" shape=parallelogram];
 *     refs [label="GooseFieldRef[]\nid/vtype/value", tooltip="Zero-copy references"];
 *     branch [label="Field == allData?", shape=diamond, fillcolor="#fff8d9", tooltip="Only [11] triggers MMS recursion"];
 *     mms [label="parse_mms_sequence\n(recurse)", URL="\ref parse_mms_sequence", tooltip="Depth-first MMS decode"];
 *     emitmms [label="MmsDataRef[]", tooltip="Flat tree w/ depth+parent"];
 *     decode [label="goose_decode_* helpers", tooltip="Optional value helpers", URL="\ref goose_decode_unsigned"];
 *     detect -> goose;
 *     goose -> verify -> loop -> capacity -> refs -> branch;
 *     branch -> mms [label="Yes"];
 *     branch -> decode [label="No", style=dashed];
 *     mms -> emitmms -> decode;
 * }
 * \enddot
 */

#ifndef GOOSE_PARSER_H
#define GOOSE_PARSER_H

#include <stdint.h>
#include <stddef.h>
#include "asn1_ber.h"

/**
 * @brief Status codes returned by GOOSE parsing functions.
 *
 * @details
 * All parsing functions return these codes to indicate success or
 * categorize failures. Negative values indicate errors.
 *
 * @par Error Handling Example
 * @code{.c}
 * GooseStatus st = goose_parse_pdu(buf, len, fields, &fc, mms, &mc);
 * switch (st) {
 *     case GOOSE_OK: break;
 *     case GOOSE_ERR_BER: printf("Malformed BER encoding\n"); break;
 *     case GOOSE_ERR_NOT_GOOSE: printf("Not a GOOSE PDU\n"); break;
 *     case GOOSE_ERR_TOO_MANY_FIELDS: printf("Increase field array\n"); break;
 *     case GOOSE_ERR_TOO_MANY_MMS: printf("Increase MMS array\n"); break;
 * }
 * @endcode
 */
typedef enum
{
    GOOSE_OK = 0,              /**< Success - parsing completed without errors. */
    GOOSE_ERR_BER = -1,        /**< BER parse error - malformed or truncated TLV. */
    GOOSE_ERR_NOT_GOOSE = -2,  /**< Not a GOOSE PDU - tag != APPLICATION 1 (0x61). */
    GOOSE_ERR_TOO_MANY_FIELDS = -3, /**< Field array capacity exceeded. */
    GOOSE_ERR_TOO_MANY_MMS = -4     /**< MMS array capacity exceeded. */
} GooseStatus;

/**
 * @brief Identifiers for GOOSE top-level fields (context-specific tags [0]..[11]).
 *
 * @details
 * These correspond to the BER context-specific tags used in the goosePdu
 * SEQUENCE. The tag number directly maps to the field identifier.
 *
 * | Tag | Field | Type | Description |
 * |-----|-------|------|-------------|
 * | [0] | gocbRef | VisibleString | GOOSE Control Block reference |
 * | [1] | timeAllowedToLive | INTEGER | Max time until next message (ms) |
 * | [2] | datSet | VisibleString | Dataset reference |
 * | [3] | goID | VisibleString | GOOSE identifier (optional) |
 * | [4] | t | UtcTime | Event timestamp |
 * | [5] | stNum | INTEGER | State number |
 * | [6] | sqNum | INTEGER | Sequence number |
 * | [7] | test | BOOLEAN | Test mode flag |
 * | [8] | confRev | INTEGER | Configuration revision |
 * | [9] | ndsCom | BOOLEAN | Needs commissioning flag |
 * | [10] | numDatSetEntries | INTEGER | Number of data entries |
 * | [11] | allData | SEQUENCE | MMS Data values |
 */
typedef enum
{
    GOOSE_FID_GOCBREF = 0,              /**< [0] gocbRef - Control block reference */
    GOOSE_FID_TIME_ALLOWED_TO_LIVE = 1, /**< [1] timeAllowedToLive - TTL in ms */
    GOOSE_FID_DATSET = 2,               /**< [2] datSet - Dataset reference */
    GOOSE_FID_GOID = 3,                 /**< [3] goID - GOOSE identifier */
    GOOSE_FID_T = 4,                    /**< [4] t - Event timestamp (UTC) */
    GOOSE_FID_STNUM = 5,                /**< [5] stNum - State number */
    GOOSE_FID_SQNUM = 6,                /**< [6] sqNum - Sequence number */
    GOOSE_FID_TEST = 7,                 /**< [7] test - Test mode flag */
    GOOSE_FID_CONFREV = 8,              /**< [8] confRev - Config revision */
    GOOSE_FID_NDSCOM = 9,               /**< [9] ndsCom - Needs commissioning */
    GOOSE_FID_NUM_DATASET_ENTRIES = 10, /**< [10] numDatSetEntries - Entry count */
    GOOSE_FID_ALLDATA = 11,             /**< [11] allData - MMS Data sequence */
    GOOSE_FID_UNKNOWN = 255             /**< Unknown or unsupported field */
} GooseFieldId;

/**
 * @brief Expected value type for a GOOSE field (logical interpretation).
 *
 * @details
 * This enum provides a hint about how to interpret the raw BER value bytes.
 * The actual data is always accessible as raw bytes via GooseFieldRef.value.
 */
typedef enum
{
    GOOSE_VTYPE_UNKNOWN = 0,    /**< Unknown or unsupported type */
    GOOSE_VTYPE_VISIBLE_STRING, /**< Printable ASCII string (gocbRef, datSet, goID) */
    GOOSE_VTYPE_UINT,           /**< Unsigned integer (stNum, sqNum, confRev, etc.) */
    GOOSE_VTYPE_INT,            /**< Signed integer */
    GOOSE_VTYPE_BOOLEAN,        /**< Boolean (test, ndsCom) */
    GOOSE_VTYPE_OCTET_STRING,   /**< Arbitrary byte sequence */
    GOOSE_VTYPE_UTCTIME,        /**< IEC 61850 UTC time (8 bytes: sec + frac) */
    GOOSE_VTYPE_MMS_DATA_SEQ    /**< allData: contains MMS Data sequence */
} GooseValueType;

/**
 * @brief MMS Data types used in IEC 61850 GOOSE allData field.
 *
 * @details
 * The allData field contains a sequence of MMS Data elements. Each element
 * is tagged with a context-specific tag that indicates its type.
 *
 * ## Common Data Types in GOOSE
 * | Type | Tag | IEC 61850 Usage |
 * |------|-----|-----------------|
 * | BOOLEAN | 0x83 | SPS.stVal (Single Point Status) |
 * | BIT_STRING | 0x84 | DPS.stVal (2 bits), Quality (13 bits) |
 * | INTEGER | 0x85 | INS.stVal (Integer Status) |
 * | UNSIGNED | 0x86 | Counter values |
 * | FLOATING_POINT | 0x87 | MV.mag (Measured Value magnitude) |
 * | UTC_TIME | 0x91 | Timestamps |
 * | STRUCTURE | 0x82 | Composite data objects |
 *
 * @par MMS Tag Encoding
 * @code
 * Tag byte = 0x80 | type_number
 * Example: BOOLEAN = 0x80 | 0x03 = 0x83
 * @endcode
 */
typedef enum
{
    MMS_TYPE_UNKNOWN = 0,       /**< Unrecognized tag */
    MMS_TYPE_ARRAY,             /**< 0x81 - Ordered collection of same type */
    MMS_TYPE_STRUCTURE,         /**< 0x82 - Named collection of different types */
    MMS_TYPE_BOOLEAN,           /**< 0x83 - TRUE/FALSE (SPS status) */
    MMS_TYPE_BIT_STRING,        /**< 0x84 - Bit sequence (DPS, Quality) */
    MMS_TYPE_INTEGER,           /**< 0x85 - Signed integer */
    MMS_TYPE_UNSIGNED,          /**< 0x86 - Unsigned integer */
    MMS_TYPE_FLOATING_POINT,    /**< 0x87 - IEEE 754 float (MV magnitude) */
    MMS_TYPE_OCTET_STRING,      /**< 0x89 - Arbitrary bytes */
    MMS_TYPE_VISIBLE_STRING,    /**< 0x8A - Printable ASCII */
    MMS_TYPE_TIME_OF_DAY,       /**< 0x8C - Time since midnight */
    MMS_TYPE_BCD,               /**< 0x8D - Binary Coded Decimal */
    MMS_TYPE_BOOLEAN_ARRAY,     /**< 0x8E - Array of booleans */
    MMS_TYPE_UTC_TIME           /**< 0x91 - IEC 61850 timestamp */
} MmsDataType;

/**
 * @brief Reference to one top-level GOOSE field (zero-copy).
 *
 * @details
 * This structure provides direct access to a GOOSE field's value without
 * copying data. The pointers remain valid as long as the original buffer
 * is not modified or freed.
 *
 * @par Memory Layout
 * @code
 * Original buffer:  [......goosePdu......[field TLV]......]
 *                                              ^
 *                                              |
 * GooseFieldRef.value ────────────────────────┘
 * @endcode
 *
 * @warning Do not use after freeing the original buffer.
 */
typedef struct
{
    GooseFieldId    id;        /**< Logical field identifier (gocbRef, stNum, etc.) */
    GooseValueType  vtype;     /**< Expected value type for interpretation */
    uint8_t         tag_octet; /**< Raw first tag byte (0x80..0x8B or 0xAB) */
    const uint8_t  *value;     /**< Direct pointer to BER value bytes (zero-copy) */
    size_t          value_len; /**< Length of value in bytes */
} GooseFieldRef;

/**
 * @brief Reference to one MMS Data element inside allData (zero-copy).
 *
 * @details
 * MMS Data elements can be nested (ARRAY, STRUCTURE contain children).
 * This structure provides a flat representation with depth and parent
 * information to reconstruct the tree if needed.
 *
 * ## Flat Tree Representation
 * @code
 * allData = STRUCTURE {
 *     SPS.stVal = TRUE,       // index=0, depth=1, parent=root
 *     Quality = 0x0000,       // index=1, depth=1, parent=root
 *     MV = STRUCTURE {        // index=2, depth=1, parent=root
 *         mag = 123.456,      // index=3, depth=2, parent=2
 *         q = 0x0000          // index=4, depth=2, parent=2
 *     }
 * }
 * @endcode
 */
typedef struct
{
    size_t          index;        /**< Sequential index in the flat MMS array */
    int             depth;        /**< Nesting depth: 0 = top-level in allData */
    int             parent_index; /**< Parent element index, or -1 for root elements */
    MmsDataType     type;         /**< MMS Data type (BOOLEAN, BIT_STRING, etc.) */
    uint8_t         tag_octet;    /**< Raw first tag byte for this element */
    const uint8_t  *value;        /**< Direct pointer to value bytes (zero-copy) */
    size_t          value_len;    /**< Length of value in bytes */
} MmsDataRef;

/**
 * @brief Returns a human-readable name for a GOOSE field identifier.
 *
 * @details
 * Converts the enum value to a static string for diagnostic output.
 *
 * @param[in] id Field identifier to convert.
 * @return Constant string (e.g., "stNum", "sqNum", "allData").
 *         Returns "unknown" for unrecognized values.
 *
 * @par Example
 * @code{.c}
 * printf("Field: %s\n", goose_field_name(GOOSE_FID_STNUM));  // "stNum"
 * @endcode
 */
const char *goose_field_name(GooseFieldId id);

/**
 * @brief Returns a human-readable name for an MMS Data type.
 *
 * @details
 * Converts the enum value to a static string for diagnostic output.
 *
 * @param[in] t MMS Data type to convert.
 * @return Constant string (e.g., "BOOLEAN", "BIT_STRING", "FLOATING_POINT").
 *         Returns "unknown" for unrecognized values.
 *
 * @par Example
 * @code{.c}
 * printf("Type: %s\n", mms_type_name(MMS_TYPE_BOOLEAN));  // "BOOLEAN"
 * @endcode
 */
const char *mms_type_name(MmsDataType t);

/**
 * @brief Locates a GOOSE PDU (tag 0x61) within a larger buffer.
 *
 * @details
 * Scans the input buffer for the APPLICATION 1 tag (0x61) that marks the
 * start of a goosePdu. This is useful when the buffer contains additional
 * headers (Ethernet, APPID) before the GOOSE PDU.
 *
 * ## Typical Frame Structure
 * @code
 * [Ethernet Header (14)] [802.1Q (4)] [EtherType (2)] [APPID (4)] [goosePdu...]
 *                                                                  ^
 *                                                                  |
 *                                     p_pdu points here ───────────┘
 * @endcode
 *
 * @param[in]  buf       Input buffer (typically full Ethernet frame).
 * @param[in]  len       Total buffer length in bytes.
 * @param[out] p_pdu     Output: pointer to start of goosePdu (tag 0x61).
 * @param[out] p_pdu_len Output: total length of goosePdu TLV (tag+length+value).
 *
 * @return GOOSE_OK if found successfully.
 * @return GOOSE_ERR_NOT_GOOSE if no 0x61 tag found.
 * @return GOOSE_ERR_BER if tag found but TLV is malformed.
 *
 * @par Example
 * @code{.c}
 * uint8_t frame[1500];
 * size_t frame_len = receive_ethernet_frame(frame, sizeof(frame));
 *
 * const uint8_t *pdu;
 * size_t pdu_len;
 * if (goose_find_pdu(frame, frame_len, &pdu, &pdu_len) == GOOSE_OK) {
 *     // pdu now points to 0x61, pdu_len is total TLV size
 *     goose_parse_pdu(pdu, pdu_len, ...);
 * }
 * @endcode
 */
GooseStatus goose_find_pdu(const uint8_t *buf, size_t len,
                           const uint8_t **p_pdu, size_t *p_pdu_len);

/**
 * @brief Parses a GOOSE PDU and extracts all fields and MMS data.
 *
 * @details
 * This is the main parsing function. It:
 * 1. Verifies the outer TLV is APPLICATION 1 (0x61) constructed
 * 2. Iterates through all context-tagged fields [0]..[11]
 * 3. For each field, creates a GooseFieldRef with direct pointers
 * 4. When allData ([11]) is found, recursively parses MMS Data elements
 *
 * ## Zero-Copy Design
 * No data is copied - all pointers reference the original buffer directly.
 * This makes the parser very efficient but requires the buffer to remain
 * valid and unmodified while using the returned references.
 *
 * @param[in]     buf           Pointer to goosePdu TLV (starting at 0x61).
 * @param[in]     len           Total length of that TLV (tag+length+value).
 * @param[out]    fields        Caller-provided array for GooseFieldRef output.
 * @param[in,out] p_field_count In: capacity of fields array. Out: actual count.
 * @param[out]    mms           Caller-provided array for MmsDataRef output.
 * @param[in,out] p_mms_count   In: capacity of mms array. Out: actual count.
 *
 * @return GOOSE_OK on success.
 * @return GOOSE_ERR_NOT_GOOSE if outer tag is not APPLICATION 1.
 * @return GOOSE_ERR_BER if BER encoding is malformed.
 * @return GOOSE_ERR_TOO_MANY_FIELDS if fields array is too small.
 * @return GOOSE_ERR_TOO_MANY_MMS if mms array is too small.
 *
 * @par Example
 * @code{.c}
 * GooseFieldRef fields[16];
 * size_t field_count = 16;  // Capacity
 * MmsDataRef mms[64];
 * size_t mms_count = 64;    // Capacity
 *
 * GooseStatus st = goose_parse_pdu(pdu, pdu_len, fields, &field_count, mms, &mms_count);
 * if (st == GOOSE_OK) {
 *     printf("Parsed %zu fields, %zu MMS elements\n", field_count, mms_count);
 *
 *     // Access stNum field
 *     for (size_t i = 0; i < field_count; i++) {
 *         if (fields[i].id == GOOSE_FID_STNUM) {
 *             uint64_t stnum;
 *             goose_decode_unsigned(fields[i].value, fields[i].value_len, &stnum);
 *             printf("stNum = %llu\n", stnum);
 *         }
 *     }
 * }
 * @endcode
 *
 * \dot
 * digraph GooseParsePdu {
 *     rankdir=LR;
 *     node [shape=box, style="rounded,filled", fillcolor="#eef5ff"];
 *     start [label="Entry (buf/len)", URL="\ref goose_parse_pdu", tooltip="Public API"];
 *     wrap [label="ber_next_tlv outer", URL="\ref ber_next_tlv", tooltip="Read goosePdu envelope"];
 *     validate [label="APPLICATION 1?", tooltip="cls=APPLICATION, constructed=1, number=1"];
 *     reject [label="GOOSE_ERR_NOT_GOOSE", shape=octagon, fillcolor="#ffecec"];
 *     innerloop [label="while inner TLVs", tooltip="Iterate context-specific children"];
 *     read [label="ber_next_tlv inner", URL="\ref ber_next_tlv", tooltip="Read context TLV"];
 *     cap [label="field_used < capacity?", tooltip="Otherwise GOOSE_ERR_TOO_MANY_FIELDS"];
 *     caperr [label="GOOSE_ERR_TOO_MANY_FIELDS", shape=octagon, fillcolor="#ffecec"];
 *     build [label="Fill GooseFieldRef slot", tooltip="Store tag/value pointers"];
 *     classify [label="Map to GooseFieldId", tooltip="goose_field_from_context_tagnum"];
 *     branch [label="id == GOOSE_FID_ALLDATA?", shape=diamond, fillcolor="#fff8d9"];
 *     recurse [label="parse_mms_sequence", URL="\ref parse_mms_sequence", tooltip="Depth-first MMS parsing"];
 *     reserr [label="Propagate MMS error", shape=octagon, fillcolor="#ffecec"];
 *     advance [label="slide inner window", tooltip="inner += tlv.tlv_len"];
 *     done [label="Return GOOSE_OK"];
 *     start -> wrap -> validate;
 *     validate -> reject [label="No"];
 *     validate -> innerloop [label="Yes"];
 *     innerloop -> read -> cap;
 *     cap -> caperr [label="No"];
 *     cap -> build [label="Yes"];
 *     build -> classify -> branch;
 *     branch -> recurse [label="Yes"];
 *     recurse -> reserr [label="Error", style=dotted];
 *     recurse -> advance [label="OK"];
 *     branch -> advance [label="No"];
 *     advance -> innerloop [label="More TLVs", style=dashed];
 *     innerloop -> done [label="none left"];
 * }
 * \enddot
 */
GooseStatus goose_parse_pdu(const uint8_t *buf, size_t len,
                            GooseFieldRef *fields, size_t *p_field_count,
                            MmsDataRef *mms, size_t *p_mms_count);

/**
 * @brief Decodes an unsigned integer from BER value bytes.
 *
 * @details
 * Converts big-endian BER integer encoding to a native uint64_t.
 * Suitable for stNum, sqNum, confRev, timeAllowedToLive, etc.
 *
 * @param[in]  value     Pointer to BER integer bytes (big-endian).
 * @param[in]  value_len Length in bytes (1-8 supported).
 * @param[out] p_out     Output: decoded unsigned integer value.
 *
 * @return 1 on success, 0 on error (NULL pointers or length > 8).
 *
 * @par Example
 * @code{.c}
 * GooseFieldRef *stnum_field = find_field(fields, GOOSE_FID_STNUM);
 * uint64_t stnum;
 * if (goose_decode_unsigned(stnum_field->value, stnum_field->value_len, &stnum)) {
 *     printf("State number: %llu\n", stnum);
 * }
 * @endcode
 */
int goose_decode_unsigned(const uint8_t *value, size_t value_len, uint64_t *p_out);

/**
 * @brief Decodes a boolean from BER value bytes.
 *
 * @details
 * IEC 61850 BOOLEAN encoding: 0x00 = FALSE, any non-zero = TRUE.
 * Typically 1 byte in GOOSE messages.
 *
 * @param[in]  value     Pointer to BER boolean byte(s).
 * @param[in]  value_len Length in bytes (should be 1).
 * @param[out] p_out     Output: 0 for FALSE, non-zero for TRUE.
 *
 * @return 1 on success, 0 on error (NULL pointers or empty value).
 *
 * @par Example
 * @code{.c}
 * GooseFieldRef *test_field = find_field(fields, GOOSE_FID_TEST);
 * int is_test;
 * if (goose_decode_boolean(test_field->value, test_field->value_len, &is_test)) {
 *     printf("Test mode: %s\n", is_test ? "YES" : "NO");
 * }
 * @endcode
 */
int goose_decode_boolean(const uint8_t *value, size_t value_len, int *p_out);

#endif /* GOOSE_PARSER_H */

/* goose_parser.c */
/**
 * @file goose_parser.c
 * @brief Implementation of GOOSE ASN.1/BER Parser
 * 
 * @details
 * This file implements the GOOSE PDU parsing functions declared in goose_parser.h.
 * It provides zero-copy parsing of IEC 61850 GOOSE messages.
 * 
 * @see goose_parser.h for public API documentation
 * @see asn1_ber.h for low-level BER decoding
 */

#include "goose_parser.h"

/* ============================================================================
 * INTERNAL HELPER FUNCTIONS
 * ============================================================================ */

/**
 * @brief Maps a context-specific tag number to GooseFieldId.
 * 
 * @details
 * In GOOSE PDU, fields are tagged with context-specific tags [0] through [11].
 * This function converts the tag number to the corresponding GooseFieldId enum.
 * 
 * @param[in] n Tag number from the BER context-specific tag (0-11).
 * @return GooseFieldId matching the tag, or GOOSE_FID_UNKNOWN if out of range.
 * 
 * @par Mapping Table
 * | Tag | Field ID |
 * |-----|----------|
 * | 0 | GOOSE_FID_GOCBREF |
 * | 1 | GOOSE_FID_TIME_ALLOWED_TO_LIVE |
 * | ... | ... |
 * | 11 | GOOSE_FID_ALLDATA |
 * | >11 | GOOSE_FID_UNKNOWN |
 */
static GooseFieldId goose_field_from_context_tagnum(uint32_t n)
{
    if (n <= 11U)
    {
        return (GooseFieldId)n;
    }
    return GOOSE_FID_UNKNOWN;
}

/**
 * @brief Determines the expected value type for a GOOSE field.
 * 
 * @details
 * Each GOOSE field has an expected data type per IEC 61850-8-1.
 * This function returns the logical type hint for a given field.
 * 
 * @param[in] id Field identifier.
 * @return GooseValueType indicating how to interpret the field's value bytes.
 * 
 * @par Type Mapping
 * | Field | Type |
 * |-------|------|
 * | gocbRef, datSet, goID | VISIBLE_STRING |
 * | timeAllowedToLive, stNum, sqNum, confRev, numDatSetEntries | UINT |
 * | test, ndsCom | BOOLEAN |
 * | t | UTCTIME |
 * | allData | MMS_DATA_SEQ |
 */
static GooseValueType goose_expected_type(GooseFieldId id)
{
    switch (id)
    {
        case GOOSE_FID_GOCBREF:
        case GOOSE_FID_DATSET:
        case GOOSE_FID_GOID:
            return GOOSE_VTYPE_VISIBLE_STRING;

        case GOOSE_FID_TIME_ALLOWED_TO_LIVE:
        case GOOSE_FID_STNUM:
        case GOOSE_FID_SQNUM:
        case GOOSE_FID_CONFREV:
        case GOOSE_FID_NUM_DATASET_ENTRIES:
            return GOOSE_VTYPE_UINT;

        case GOOSE_FID_TEST:
        case GOOSE_FID_NDSCOM:
            return GOOSE_VTYPE_BOOLEAN;

        case GOOSE_FID_T:
            return GOOSE_VTYPE_UTCTIME;

        case GOOSE_FID_ALLDATA:
            return GOOSE_VTYPE_MMS_DATA_SEQ;

        default:
            return GOOSE_VTYPE_UNKNOWN;
    }
}

/**
 * @brief Converts an MMS tag byte to MmsDataType.
 * 
 * @details
 * IEC 61850 MMS Data elements use context-specific tags in the 0x80 range.
 * This function maps the first tag octet to the corresponding MmsDataType.
 * 
 * @param[in] tag0 First tag octet from the MMS Data element.
 * @return MmsDataType corresponding to the tag, or MMS_TYPE_UNKNOWN.
 * 
 * @par Tag Mapping (IEC 61850 MMS)
 * | Tag | Type | Description |
 * |-----|------|-------------|
 * | 0x81 | ARRAY | Ordered collection |
 * | 0x82 | STRUCTURE | Named collection |
 * | 0x83 | BOOLEAN | TRUE/FALSE |
 * | 0x84 | BIT_STRING | Bit sequence |
 * | 0x85 | INTEGER | Signed integer |
 * | 0x86 | UNSIGNED | Unsigned integer |
 * | 0x87 | FLOATING_POINT | IEEE 754 float |
 * | 0x89 | OCTET_STRING | Arbitrary bytes |
 * | 0x8A | VISIBLE_STRING | Printable ASCII |
 * | 0x8C | TIME_OF_DAY | Time since midnight |
 * | 0x8D | BCD | Binary Coded Decimal |
 * | 0x8E | BOOLEAN_ARRAY | Array of booleans |
 * | 0x91 | UTC_TIME | IEC 61850 timestamp |
 */
static MmsDataType mms_type_from_tag_octet(uint8_t tag0)
{
    /* IEC 61850 MMS Data commonly uses context-specific tags in 0x81.. etc. */
    switch (tag0)
    {
        case 0x81: return MMS_TYPE_ARRAY;
        case 0x82: return MMS_TYPE_STRUCTURE;
        case 0x83: return MMS_TYPE_BOOLEAN;
        case 0x84: return MMS_TYPE_BIT_STRING;
        case 0x85: return MMS_TYPE_INTEGER;
        case 0x86: return MMS_TYPE_UNSIGNED;
        case 0x87: return MMS_TYPE_FLOATING_POINT;
        case 0x89: return MMS_TYPE_OCTET_STRING;
        case 0x8A: return MMS_TYPE_VISIBLE_STRING;
        case 0x8C: return MMS_TYPE_TIME_OF_DAY;
        case 0x8D: return MMS_TYPE_BCD;
        case 0x8E: return MMS_TYPE_BOOLEAN_ARRAY;
        case 0x91: return MMS_TYPE_UTC_TIME;
        default:   return MMS_TYPE_UNKNOWN;
    }
}

/**
 * @brief Recursively parses MMS Data TLVs inside the GOOSE allData field.
 *
 * @details
 * This function performs a depth-first traversal of nested MMS Data structures.
 * It handles ARRAY and STRUCTURE types by recursing into their children.
 * 
 * ## Algorithm
 * 1. Iterate through TLVs in the buffer
 * 2. For each TLV, store a flat MmsDataRef with depth/parent info
 * 3. If TLV is constructed (ARRAY/STRUCTURE), recurse into its value
 * 4. Continue until buffer exhausted or capacity exceeded
 *
 * @param[in]     buf        Pointer to first byte of the sequence.
 * @param[in]     len        Length of sequence in bytes.
 * @param[out]    mms        Output array of MmsDataRef.
 * @param[in,out] p_mms_cnt  In: capacity remaining. Out: capacity after additions.
 * @param[in]     depth      Current nesting depth (0 = top-level in allData).
 * @param[in]     parent_idx Parent element index, or -1 for root elements.
 *
 * @return GOOSE_OK on success.
 * @return GOOSE_ERR_BER if BER encoding is malformed.
 * @return GOOSE_ERR_TOO_MANY_MMS if array capacity exceeded.
 *
 * @par Example Call Chain
 * @code
 * allData contains: STRUCTURE { BOOLEAN, BIT_STRING, STRUCTURE { FLOAT } }
 * 
 * parse_mms_sequence() depth=0:
 *   → MmsDataRef[0] = STRUCTURE, depth=0
 *     parse_mms_sequence() depth=1:
 *       → MmsDataRef[1] = BOOLEAN, depth=1, parent=0
 *       → MmsDataRef[2] = BIT_STRING, depth=1, parent=0
 *       → MmsDataRef[3] = STRUCTURE, depth=1, parent=0
 *         parse_mms_sequence() depth=2:
 *           → MmsDataRef[4] = FLOAT, depth=2, parent=3
 * @endcode
 *
 * \dot
 * digraph ParseMmsSequence {
 *     rankdir=LR;
 *     node [shape=box, style="rounded,filled", fillcolor="#eef5ff"];
 *     start [label="parse_mms_sequence(depth, parent)", URL="\ref parse_mms_sequence", tooltip="Recursive helper"];
 *     cap [label="remaining slots?", tooltip="Uses *p_mms_cnt as reverse index"];
 *     caperr [label="GOOSE_ERR_TOO_MANY_MMS", shape=octagon, fillcolor="#ffecec"];
 *     next [label="ber_next_tlv", URL="\ref ber_next_tlv", tooltip="Iterate child TLVs"];
 *     emit [label="Write MmsDataRef entry", tooltip="Store index/depth/parent/tag"];
 *     depthnode [label="Depth++", tooltip="child inherits parent index"];
 *     check [label="tlv.tag.constructed?", shape=diamond, fillcolor="#fff8d9"];
 *     recurse [label="parse_mms_sequence(value, len)", URL="\ref parse_mms_sequence", tooltip="DFS child sequence"];
 *     bubble [label="Propagate status", shape=parallelogram, tooltip="Return first error"];
 *     advance [label="off += tlv.tlv_len", tooltip="Advance window"];
 *     done [label="Return GOOSE_OK"];
 *     start -> cap;
 *     cap -> caperr [label="No"];
 *     cap -> next [label="Yes"];
 *     next -> emit -> depthnode -> check;
 *     check -> recurse [label="Yes"];
 *     recurse -> bubble [label="Error", style=dotted];
 *     recurse -> advance [label="OK"];
 *     bubble -> done [style=dotted];
 *     check -> advance [label="No"];
 *     advance -> cap [label="more TLVs", style=dashed];
 *     next -> done [label="none", style=dashed];
 * }
 * \enddot
 */
static GooseStatus parse_mms_sequence(const uint8_t *buf, size_t len,
                                      MmsDataRef *mms, size_t *p_mms_cnt,
                                      int depth, int parent_idx)
{
    size_t off = 0U;

    while (off < len)
    {
        BerTlv tlv;
        size_t before = off;
        GooseStatus st;

        if (!ber_next_tlv(buf, len, &off, &tlv))
        {
            return GOOSE_ERR_BER;
        }

        if (*p_mms_cnt == 0U)
        {
            return GOOSE_ERR_TOO_MANY_MMS;
        }

        /* Use the last slot and then advance pointer. */
        {
            size_t idx = 0U;
            MmsDataRef *r;

            /* We treat the array as "capacity remaining" via p_mms_cnt.
             * For embedded use, you may prefer the opposite convention.
             */
            idx = (*p_mms_cnt) - 1U;
            r = &mms[idx];

            r->index = idx;
            r->depth = depth;
            r->parent_index = parent_idx;
            r->type = mms_type_from_tag_octet(tlv.tag.first_octet);
            r->tag_octet = tlv.tag.first_octet;
            r->value = tlv.value;
            r->value_len = tlv.value_len;
        }

        /* Decrement "remaining capacity". */
        (*p_mms_cnt)--;

        /* Recurse into constructed types (Array / Structure). */
        if (tlv.tag.constructed)
        {
            int this_parent = (int)((*p_mms_cnt)); /* not perfect, but consistent with "reverse filling". */

            st = parse_mms_sequence(tlv.value, tlv.value_len,
                                    mms, p_mms_cnt,
                                    depth + 1, this_parent);
            if (st != GOOSE_OK)
            {
                return st;
            }
        }

        if (off == before)
        {
            return GOOSE_ERR_BER;
        }
    }

    return GOOSE_OK;
}

/* ============================================================================
 * PUBLIC API IMPLEMENTATION
 * ============================================================================ */

/**
 * @brief Returns a human-readable name for a GOOSE field identifier.
 * 
 * @details
 * Converts a GooseFieldId enum value to its corresponding IEC 61850-8-1
 * field name string. Useful for logging and debugging GOOSE messages.
 * 
 * @param[in] id The GOOSE field identifier.
 * @return Null-terminated string with the field name.
 *         Returns "unknown" for unrecognized field IDs.
 * 
 * @par Example
 * @code
 * GooseFieldId id = GOOSE_FID_STNUM;
 * printf("Field: %s\n", goose_field_name(id));  // Output: "Field: stNum"
 * @endcode
 * 
 * @note Thread-safe; returns pointer to static string literal.
 */
const char *goose_field_name(GooseFieldId id)
{
    switch (id)
    {
        case GOOSE_FID_GOCBREF:             return "gocbRef";
        case GOOSE_FID_TIME_ALLOWED_TO_LIVE:return "timeAllowedToLive";
        case GOOSE_FID_DATSET:              return "datSet";
        case GOOSE_FID_GOID:                return "goID";
        case GOOSE_FID_T:                   return "t";
        case GOOSE_FID_STNUM:               return "stNum";
        case GOOSE_FID_SQNUM:               return "sqNum";
        case GOOSE_FID_TEST:                return "test";
        case GOOSE_FID_CONFREV:             return "confRev";
        case GOOSE_FID_NDSCOM:              return "ndsCom";
        case GOOSE_FID_NUM_DATASET_ENTRIES: return "numDatSetEntries";
        case GOOSE_FID_ALLDATA:             return "allData";
        default:                            return "unknown";
    }
}

/**
 * @brief Returns a human-readable name for an MMS data type.
 * 
 * @details
 * Converts an MmsDataType enum value to its corresponding IEC 61850-9-2
 * type name string. Useful for logging MMS data structure contents.
 * 
 * @param[in] t The MMS data type.
 * @return Null-terminated string with the type name.
 *         Returns "Unknown" for unrecognized types.
 * 
 * @par Example
 * @code
 * MmsDataType t = MMS_TYPE_BOOLEAN;
 * printf("Type: %s\n", mms_type_name(t));  // Output: "Type: Boolean"
 * @endcode
 * 
 * @note Thread-safe; returns pointer to static string literal.
 */
const char *mms_type_name(MmsDataType t)
{
    switch (t)
    {
        case MMS_TYPE_ARRAY:          return "Array";
        case MMS_TYPE_STRUCTURE:      return "Structure";
        case MMS_TYPE_BOOLEAN:        return "Boolean";
        case MMS_TYPE_BIT_STRING:     return "BitString";
        case MMS_TYPE_INTEGER:        return "Integer";
        case MMS_TYPE_UNSIGNED:       return "Unsigned";
        case MMS_TYPE_FLOATING_POINT: return "FloatingPoint";
        case MMS_TYPE_OCTET_STRING:   return "OctetString";
        case MMS_TYPE_VISIBLE_STRING: return "VisibleString";
        case MMS_TYPE_TIME_OF_DAY:    return "TimeOfDay";
        case MMS_TYPE_BCD:            return "BCD";
        case MMS_TYPE_BOOLEAN_ARRAY:  return "BooleanArray";
        case MMS_TYPE_UTC_TIME:       return "UtcTime";
        default:                      return "Unknown";
    }
}

/**
 * @brief Locates GOOSE PDU in an Ethernet frame buffer.
 * 
 * @details
 * Scans the input buffer for a GOOSE PDU starting with the Application tag
 * (0x61). This function handles frames with variable-length Ethernet headers
 * (e.g., VLAN-tagged frames with different offsets).
 * 
 * ## Detection Algorithm
 * 1. Scan for byte 0x61 (APPLICATION CONSTRUCTED, tag #1)
 * 2. Attempt to parse as BER TLV
 * 3. Verify tag class and structure
 * 4. Return pointer and length on success
 * 
 * @param[in]  buf       Pointer to raw frame data (Ethernet header included).
 * @param[in]  len       Total length of the frame buffer in bytes.
 * @param[out] p_pdu     On success, receives pointer to start of GOOSE PDU.
 * @param[out] p_pdu_len On success, receives length of GOOSE PDU in bytes.
 * 
 * @return GOOSE_OK if PDU found and output parameters are set.
 * @return GOOSE_ERR_BER if input parameters are NULL.
 * @return GOOSE_ERR_NOT_GOOSE if no GOOSE PDU found in the buffer.
 * 
 * @par Example
 * @code
 * const uint8_t *pdu;
 * size_t pdu_len;
 * 
 * // frame_data contains a captured GOOSE Ethernet frame
 * GooseStatus st = goose_find_pdu(frame_data, frame_len, &pdu, &pdu_len);
 * if (st == GOOSE_OK) {
 *     // pdu now points to the GOOSE PDU (starting at 0x61)
 *     printf("Found GOOSE PDU at offset %zu, length %zu\n",
 *            pdu - frame_data, pdu_len);
 * }
 * @endcode
 * 
 * @warning Zero-copy: returned pointer points into the original buffer.
 *          Do not free or modify the input buffer while using the output.
 * 
 * @see goose_parse_pdu() to parse the located PDU
 */
GooseStatus goose_find_pdu(const uint8_t *buf, size_t len,
                           const uint8_t **p_pdu, size_t *p_pdu_len)
{
    size_t i;

    if (buf == 0 || p_pdu == 0 || p_pdu_len == 0)
    {
        return GOOSE_ERR_BER;
    }

    for (i = 0U; i + 2U < len; i++)
    {
        if (buf[i] != 0x61U)
        {
            continue;
        }

        /* Try to read a TLV from this position. */
        {
            size_t off = i;
            BerTlv tlv;

            if (!ber_next_tlv(buf, len, &off, &tlv))
            {
                continue;
            }

            if (tlv.tag.cls == ASN1_CLASS_APPLICATION &&
                tlv.tag.constructed != 0U &&
                tlv.tag.number == 1U)
            {
                *p_pdu = buf + i;
                *p_pdu_len = tlv.tlv_len;
                return GOOSE_OK;
            }
        }
    }

    return GOOSE_ERR_NOT_GOOSE;
}

/**
 * @brief Parses a GOOSE PDU and extracts all fields and MMS data elements.
 * 
 * @details
 * Performs a complete parse of a GOOSE PDU (IEC 61850-8-1), extracting:
 * - All GOOSE header fields (gocbRef, stNum, sqNum, etc.)
 * - All MMS Data elements from the allData sequence
 * 
 * ## Parsing Steps
 * 1. Verify outer APPLICATION CONSTRUCTED tag (0x61)
 * 2. Iterate through context-tagged GOOSE fields
 * 3. For allData field, recursively parse MMS Data sequence
 * 4. Store results in caller-provided arrays
 * 
 * @param[in]     buf            Pointer to start of GOOSE PDU (at 0x61 tag).
 * @param[in]     len            Length of PDU buffer.
 * @param[out]    fields         Pre-allocated array for GooseFieldRef entries.
 * @param[in,out] p_field_count  In: array capacity. Out: actual fields parsed.
 * @param[out]    mms            Pre-allocated array for MmsDataRef entries.
 * @param[in,out] p_mms_count    In: array capacity. Out: remaining capacity
 *                               (capacity - actual count).
 * 
 * @return GOOSE_OK on success.
 * @return GOOSE_ERR_BER if BER encoding malformed or NULL parameters.
 * @return GOOSE_ERR_NOT_GOOSE if buffer does not start with GOOSE PDU.
 * @return GOOSE_ERR_TOO_MANY_FIELDS if fields array too small.
 * @return GOOSE_ERR_TOO_MANY_MMS if mms array too small.
 * 
 * @par Example
 * @code
 * GooseFieldRef fields[16];
 * MmsDataRef mms[64];
 * size_t field_count = 16;
 * size_t mms_count = 64;
 * 
 * GooseStatus st = goose_parse_pdu(pdu, pdu_len, 
 *                                   fields, &field_count,
 *                                   mms, &mms_count);
 * if (st == GOOSE_OK) {
 *     // Print header fields
 *     for (size_t i = 0; i < field_count; i++) {
 *         printf("  %s: len=%zu\n", 
 *                goose_field_name(fields[i].id), 
 *                fields[i].value_len);
 *     }
 *     
 *     // Calculate actual MMS entries used
 *     size_t mms_used = 64 - mms_count;  // capacity - remaining
 *     printf("MMS entries: %zu\n", mms_used);
 * }
 * @endcode
 * 
 * @note Zero-copy: GooseFieldRef and MmsDataRef contain pointers into
 *       the original buffer. Do not modify the buffer while using results.
 * 
 * @see goose_find_pdu() to locate PDU in an Ethernet frame
 * @see GooseFieldRef for field structure details
 * @see MmsDataRef for MMS data structure details
 */
GooseStatus goose_parse_pdu(const uint8_t *buf, size_t len,
                            GooseFieldRef *fields, size_t *p_field_count,
                            MmsDataRef *mms, size_t *p_mms_count)
{
    size_t off = 0U;
    BerTlv outer;
    const uint8_t *inner;
    size_t inner_len;
    size_t field_capacity;
    size_t field_used = 0U;
    int have_allData = 0;
    GooseStatus st;

    if (buf == 0 || fields == 0 || p_field_count == 0 || mms == 0 || p_mms_count == 0)
    {
        return GOOSE_ERR_BER;
    }

    field_capacity = *p_field_count;

    if (!ber_next_tlv(buf, len, &off, &outer))
    {
        return GOOSE_ERR_BER;
    }

    if (!(outer.tag.cls == ASN1_CLASS_APPLICATION &&
          outer.tag.constructed != 0U &&
          outer.tag.number == 1U))
    {
        return GOOSE_ERR_NOT_GOOSE;
    }

    inner = outer.value;
    inner_len = outer.value_len;

    while (1)
    {
        BerTlv tlv;
        GooseFieldRef *fr;

        if (off >= len && inner_len == 0U)
        {
            break;
        }

        if (inner_len == 0U)
        {
            break;
        }

        {
            size_t inner_off = 0U;
            if (!ber_next_tlv(inner, inner_len, &inner_off, &tlv))
            {
                break;
            }
            /* Move "window" forward. */
            inner += tlv.tlv_len;
            inner_len -= tlv.tlv_len;
        }

        if (field_used >= field_capacity)
        {
            return GOOSE_ERR_TOO_MANY_FIELDS;
        }

        fr = &fields[field_used];
        field_used++;

        fr->tag_octet = tlv.tag.first_octet;
        fr->value = tlv.value;
        fr->value_len = tlv.value_len;
        fr->id = GOOSE_FID_UNKNOWN;
        fr->vtype = GOOSE_VTYPE_UNKNOWN;

        if (tlv.tag.cls == ASN1_CLASS_CONTEXT)
        {
            GooseFieldId id = goose_field_from_context_tagnum(tlv.tag.number);
            fr->id = id;
            fr->vtype = goose_expected_type(id);
        }

        if (fr->id == GOOSE_FID_ALLDATA)
        {
            have_allData = 1;
            /* For MMS parsing, p_mms_count is treated as remaining capacity. */
            st = parse_mms_sequence(tlv.value, tlv.value_len,
                                    mms, p_mms_count,
                                    0, -1);
            if (st != GOOSE_OK)
            {
                return st;
            }
        }
    }

    *p_field_count = field_used;

    (void)have_allData; /* You can check this flag if needed. */

    return GOOSE_OK;
}

/**
 * @brief Decodes a BER-encoded unsigned integer value.
 * 
 * @details
 * Converts a big-endian byte sequence (from a BER TLV value field) to
 * a native 64-bit unsigned integer. Handles values from 1 to 8 bytes.
 * 
 * ## Byte Order
 * BER integers are stored in big-endian format:
 * - Byte[0] = MSB (most significant byte)
 * - Byte[n-1] = LSB (least significant byte)
 * 
 * @param[in]  value     Pointer to the BER value bytes.
 * @param[in]  value_len Length of value in bytes (1-8).
 * @param[out] p_out     Receives the decoded unsigned integer.
 * 
 * @return 1 (true) on success, 0 (false) on failure.
 * 
 * @retval 0 If value is NULL, p_out is NULL, value_len is 0, or value_len > 8.
 * @retval 1 On successful decode.
 * 
 * @par Example
 * @code
 * // From a GooseFieldRef for stNum
 * GooseFieldRef *stnum_field = &fields[GOOSE_FID_STNUM];
 * uint64_t stnum;
 * 
 * if (goose_decode_unsigned(stnum_field->value, 
 *                           stnum_field->value_len, &stnum)) {
 *     printf("stNum = %llu\n", stnum);
 * }
 * @endcode
 * 
 * @par Decoding Process
 * @code
 * // Input: value = [0x01, 0x02, 0x03], value_len = 3
 * // Result: 0x010203 = 66051
 * 
 * // Input: value = [0xFF], value_len = 1
 * // Result: 0xFF = 255
 * @endcode
 * 
 * @note Does not handle signed integers. For signed decode, 
 *       check the MSB and sign-extend manually.
 */
int goose_decode_unsigned(const uint8_t *value, size_t value_len, uint64_t *p_out)
{
    size_t i;
    uint64_t x = 0U;

    if (value == 0 || p_out == 0 || value_len == 0U || value_len > 8U)
    {
        return 0;
    }

    for (i = 0U; i < value_len; i++)
    {
        x = (x << 8) | (uint64_t)value[i];
    }

    *p_out = x;
    return 1;
}

/**
 * @brief Decodes a BER-encoded boolean value.
 * 
 * @details
 * Converts a single-byte BER boolean to a C integer (0 or 1).
 * Per BER rules, any non-zero byte value represents TRUE.
 * 
 * ## BER Boolean Encoding
 * - Length must be exactly 1 byte
 * - Value 0x00 = FALSE
 * - Value 0x01-0xFF = TRUE (typically 0xFF is used for TRUE)
 * 
 * @param[in]  value     Pointer to the BER value bytes.
 * @param[in]  value_len Length of value (must be exactly 1).
 * @param[out] p_out     Receives 0 for FALSE, 1 for TRUE.
 * 
 * @return 1 (true) on success, 0 (false) on failure.
 * 
 * @retval 0 If value is NULL, p_out is NULL, or value_len != 1.
 * @retval 1 On successful decode.
 * 
 * @par Example
 * @code
 * // Decode a test flag from GOOSE
 * GooseFieldRef *test_field = &fields[GOOSE_FID_TEST];
 * int test_flag;
 * 
 * if (goose_decode_boolean(test_field->value, 
 *                          test_field->value_len, &test_flag)) {
 *     printf("Test mode: %s\n", test_flag ? "TRUE" : "FALSE");
 * }
 * @endcode
 * 
 * @par Decoding Examples
 * @code
 * // Input: value = [0x00], value_len = 1  → p_out = 0
 * // Input: value = [0x01], value_len = 1  → p_out = 1
 * // Input: value = [0xFF], value_len = 1  → p_out = 1
 * // Input: value = [0x00, 0x00], len = 2  → return 0 (error)
 * @endcode
 */
int goose_decode_boolean(const uint8_t *value, size_t value_len, int *p_out)
{
    if (value == 0 || p_out == 0 || value_len != 1U)
    {
        return 0;
    }

    *p_out = (value[0] != 0U) ? 1 : 0;
    return 1;
}

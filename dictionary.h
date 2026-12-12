#ifndef PDF_DICTIONARY_H_INCLUDED
#define PDF_DICTIONARY_H_INCLUDED
#include "pdf_file_format.h"

/* PDF DICTIONARY — Revision 4, 2026-12-12
 * Companion to pdf_file_format.h; depends on it, never the reverse.
 * Contains named PDF keys and typed object schemas, interpreted values,
 * lexical tables, flags, optional payload formats, parser and forensic
 * guidance moved from Revision 3. No software fingerprint database.
 * These are reference definitions, not an exhaustive machine-readable
 * ISO/Arlington schema or a parser implementation.
 *
 * Canonical representation: retain each source occurrence and generic
 * pdf_value once. Typed views are non-owning aliases of those values;
 * the layout pointers refer to the canonical layout objects. Any typed
 * scalar is a derived projection, not a second source. Do not count
 * aliased bytes or objects twice. Derived/default/recovered information
 * is not an independent declaration. Keep raw keys and invalid values.
 * pdf_ref is a document reference, not a globally unique occurrence ID;
 * use its source occurrence and revision when distinguishing replacements.
 * All located spans identify an original or decoded buffer; buffer_id is
 * analysis-local, not an on-disk PDF field. Layout spans inherit the buffer
 * of their containing view (physical file unless explicitly decoded).
 * Shared resources and metadata streams are stored once per occurrence;
 * owner associations and revision visibility are separate relations.
 * /Info and XMP are distinct declared sources; do not infer producer from
 * author or conflate absence with a decode/resolve failure.
 * NULL typed pointers signify absent entries, explicit PDF null stays a
 * value; a present but unresolved reference remains a reference.
 * Source register at end of this file preserves the Revision 3 research.
 */
#define PDF_DICTIONARY_REVISION 4u

#define PDF_XREF_MAX_OFFSET        UINT64_C(9999999999)
#define PDF_GENERATION_MAX         UINT16_C(65535)
#define PDF_BIT(n)                 (UINT32_C(1) << ((n) - 1u)) /* 1..32 only */

/* ===== 1. ALL OCTET VALUES AND LEXICAL STATES [S01-S04,S09,G01,G02,G03] ========== */
/* At a general token boundary, the following are special. Every other
 * octet in 0x00..0xFF is a regular character, not necessarily valid in
 * every token. In strings/streams, the applicable grammar overrides this.
 * 0x0B (vertical tab) is NOT PDF whitespace. Do not use C isspace().
 * Curly braces are delimiters in type-4 calculator functions; historic
 * editions list them in the general delimiter table (see 2.0 errata).
 * 0x80..0xFF can occur in binary strings, names, comments and streams;
 * never apply a global ASCII/UTF-8 conversion or strip NULs.
 */
typedef enum pdf_octet {
    PDF_NUL = 0x00, PDF_HT = 0x09, PDF_LF = 0x0A,
    PDF_FF = 0x0C, PDF_CR = 0x0D, PDF_SP = 0x20,
    PDF_PERCENT = 0x25, PDF_LPAREN = 0x28, PDF_RPAREN = 0x29,
    PDF_PLUS = 0x2B, PDF_MINUS = 0x2D, PDF_DOT = 0x2E,
    PDF_SLASH = 0x2F, PDF_DIGIT_0 = 0x30, PDF_DIGIT_9 = 0x39,
    PDF_LT = 0x3C, PDF_GT = 0x3E, PDF_UPPER_A = 0x41,
    PDF_UPPER_F = 0x46, PDF_LBRACKET = 0x5B, PDF_BACKSLASH = 0x5C,
    PDF_RBRACKET = 0x5D, PDF_LOWER_A = 0x61, PDF_LOWER_F = 0x66,
    PDF_LBRACE = 0x7B, PDF_RBRACE = 0x7D, PDF_HASH = 0x23
} pdf_octet;

typedef enum pdf_lex_context {
    PDF_LEX_BODY, PDF_LEX_LITERAL_STRING, PDF_LEX_HEX_STRING,
    PDF_LEX_NAME, PDF_LEX_COMMENT, PDF_LEX_RAW_STREAM,
    PDF_LEX_CONTENT, PDF_LEX_INLINE_IMAGE_DATA, PDF_LEX_OBJECT_STREAM,
    PDF_LEX_XREF_TABLE, PDF_LEX_XREF_STREAM, PDF_LEX_CALCULATOR,
    PDF_LEX_CMAP, PDF_LEX_EXTERNAL_PAYLOAD
} pdf_lex_context;

static inline int pdf_is_whitespace(uint8_t c) {
    return c == 0x00 || c == 0x09 || c == 0x0A || c == 0x0C ||
           c == 0x0D || c == 0x20;
}
static inline int pdf_is_delimiter(uint8_t c, int braces_are_delimiters) {
    return c == 0x28 || c == 0x29 || c == 0x3C || c == 0x3E ||
           c == 0x5B || c == 0x5D || c == 0x2F || c == 0x25 ||
           (braces_are_delimiters && (c == 0x7B || c == 0x7D));
}
static inline int pdf_hex_nibble(uint8_t c) {
    if (c >= 0x30 && c <= 0x39) return (int)(c - 0x30);
    if (c >= 0x41 && c <= 0x46) return (int)(c - 0x41 + 10);
    if (c >= 0x61 && c <= 0x66) return (int)(c - 0x61 + 10);
    return -1;
}
/* General EOL = LF, CR, CR LF. After stream keyword: LF or CR LF only.
 * % starts a comment outside string/opaque contexts; ends at CR/LF or EOF.
 * Comments are whitespace-equivalent in ordinary syntax, not within a hex
 * string (prohibited by 2.0 errata), literal string, or filter data.
 * Names/keywords/numbers end at a delimiter, whitespace, or buffer end.
 * No implicit UTF-8 decoding in lexical analysis. Keywords are exact case.
 */

/* ===== 2. FIXED RECORD SEMANTICS (layouts in pdf_file_format.h) ===== */

/* Header token is followed by EOL (outside its fixed record). First line begins at file 0.
 * Examples: 25 50 44 46 2D 31 2E 37 0A = %PDF-1.7 LF.
 *           25 50 44 46 2D 32 2E 30 0D 0A = %PDF-2.0 CRLF.
 * Binary marker: if binary data exists, the header is followed by a
 * comment line with at least four octets >= 0x80 (2.0 errata: immediately
 * after the %). Values are arbitrary,
 * NOT a secondary magic/version or checksum. Example % E2 E3 CF D3 LF.
 * A reader may tolerate a preamble; record it as nonconforming rather
 * than silently rebasing physical offsets. /Version in catalog can raise
 * the effective version; later revisions cannot lower it (2.0 errata).
 */


/* Classic cross-reference record, ISO 7.5.4. Exactly 20 octets.
 * The object NUMBER is implied by subsection start + row index; not stored.
 */

/* n: first field = absolute file offset of object's first digit;
 *    generation = current object generation (0..65534 for reuse).
 * f: first field = next free object number, not a file offset;
 *    generation = generation for possible reuse (65535 means no reuse).
 * Object 0 is free, generation 65535, head of the free list (0 terminates).
 * Some writers do not maintain a useful free list; flag, don't infer offsets.
 * Example n row with LF: "0000000015 00000 n \n".
 * Bytes: 30 30 30 30 30 30 30 30 31 35 20 30 30 30 30 30 20 6E 20 0A.
 * Subsection header (variable width) = decimal first SP decimal count EOL.
 * xref keyword (78 72 65 66) precedes one or more subsections.
 */


/* ===== 3. INTERPRETED FILE AND OBJECT VIEWS [G01-G04] ==================== */


typedef struct pdf_optional_u64 { int present; uint64_t value; } pdf_optional_u64;
/* Provenance for physical versus decoded positions; buffer_id is a local
 * identifier, not a PDF object number. Decoded buffers may nest. [G02,G04] */
typedef enum pdf_buffer_kind {
    PDF_BUFFER_FILE, PDF_BUFFER_DECRYPTED, PDF_BUFFER_FILTER_OUTPUT,
    PDF_BUFFER_OBJECT_STREAM, PDF_BUFFER_CONTENT, PDF_BUFFER_EXTERNAL,
    PDF_BUFFER_DECODED_NAME, PDF_BUFFER_DECODED_STRING
} pdf_buffer_kind;
typedef struct pdf_located_span {
    pdf_span span;
    pdf_buffer_kind buffer_kind;
    uint64_t buffer_id;
} pdf_located_span;
typedef struct pdf_optional_located_span {
    int present; pdf_located_span span;
} pdf_optional_located_span;
typedef enum pdf_parse_origin {
    PDF_ORIGIN_UNKNOWN = 0, PDF_ORIGIN_DECLARED, PDF_ORIGIN_RECOVERED,
    PDF_ORIGIN_SYNTHESIZED
} pdf_parse_origin;
typedef struct pdf_ref {
    uint64_t object_number; /* >0 for a usable reference; 0 reserved */
    uint16_t generation;    /* 0..65535 representable; 65535 free-list sentinel;
                            * object stream members use 0 */
} pdf_ref;
/* uint64_t etc. are implementation capacities, not declarations that every
 * ISO number fits in a host integer; check range before conversion. */
typedef enum pdf_value_kind {
    PDF_VALUE_NULL, PDF_VALUE_BOOLEAN, PDF_VALUE_INTEGER, PDF_VALUE_REAL,
    PDF_VALUE_LITERAL_STRING, PDF_VALUE_HEX_STRING, PDF_VALUE_NAME,
    PDF_VALUE_ARRAY, PDF_VALUE_DICTIONARY, PDF_VALUE_INDIRECT_REF,
    PDF_VALUE_STREAM
} pdf_value_kind;
typedef struct pdf_value pdf_value;
typedef struct pdf_dictionary_entry {
    pdf_located_span raw_name;       /* including slash, escape notation */
    pdf_located_span decoded_name;   /* separate name-byte buffer */
    const pdf_value *value;
} pdf_dictionary_entry;
struct pdf_value {
    pdf_value_kind kind;
    pdf_located_span source; /* including delimiters */
    union {
        int boolean;
        int64_t integer; /* overflow must be reported, not truncated */
        double real;     /* approximation; retain source for exact text */
        pdf_ref reference;
        pdf_located_span decoded_bytes; /* name/string: bytes not NUL-terminated */
        struct { const pdf_value *items; size_t count; } array;
        struct { const pdf_dictionary_entry *items; size_t count; } dictionary;
        struct { const pdf_value *dictionary; const pdf_stream_layout *layout; } stream;
    } as;
};
/* Basic grammar, schematic (WS = necessary separator; delimiters often
 * suffice without WS). No mandatory alignment or padding between objects.
 * null  = 6E 75 6C 6C; true = 74 72 75 65; false = 66 61 6C 73 65.
 * Integer: [+-]?[0-9]+; real: [+-]?([0-9]+\.[0-9]*|\.[0-9]+).
 * No scientific notation, hex integer syntax, NaN, Inf, or comma decimals.
 * Boolean/keyword spellings are exact; number tokens require full validation.
 * Array: 5B values... 5D. Empty [] valid; elements ordered, may be mixed.
 * Dictionary: 3C 3C (name value)* 3E 3E; empty <<>> valid. Names unique
 * AFTER decoding #HH. Order insignificant; key with null value is treated
 * as absent. Unknown keys are version/extension dependent, not padding.
 * Name: 2F then regular bytes, with #HH (23 hex hex) escapes in PDF 1.2+.
 *   /A#20B = name bytes 41 20 42; /A#42 and /AB are the same name.
 *   #00 is not a valid name character; slash is not part of name value.
 *   Case sensitive; no generic Unicode normalization. Empty name is legal.
 * Literal string: 28 ... 29. Balance nested unescaped parentheses.
 *   5C 6E -> LF; 5C 72 -> CR; 5C 74 -> HT; 5C 62 -> BS (08);
 *   5C 66 -> FF; 5C 28, 5C 29, 5C 5C -> literal (, ), backslash.
 *   Backslash followed by 1..3 octal digits (30..37) yields low 8 bits;
 *   backslash + EOL yields no byte; unrecognized escape ignores backslash.
 *   Unescaped CR/LF/CRLF inside literal string normalizes to one LF.
 *   Raw NUL and other binary octets can be data. No C-style \xHH escape.
 * Hex string: 3C then hex digits/whitespace then 3E (not << or >>).
 *   Each pair: (high_nibble << 4) | low_nibble. Odd last nibble padded
 *   with 0: <414> -> 41 40. Whitespace ignored, comments prohibited.
 *   <00FF> is 6 raw octets including delimiters, two decoded bytes.
 *   Text, date, identifiers, hashes and ciphertext can all be strings;
 *   delimiters do not determine semantic type. /Contents is context-specific.
 * Text string encodings: PDFDocEncoding (not Latin-1); FE FF = UTF-16BE
 * BOM; PDF 2.0 permits EF BB BF = UTF-8 BOM. Decode only when the schema
 * specifies a text string; arbitrary byte strings have no mandatory BOM.
 * Date string convention: D:YYYYMMDDHHmmSSOHH'mm' (optional trailing
 * components, timezone Z/+/- as appropriate); verify ISO version rules.
 */

typedef struct pdf_indirect_object_view {
    const pdf_indirect_object_layout *layout; /* canonical physical layout */
    pdf_ref id;
    const pdf_value *value;
    pdf_parse_origin origin;
} pdf_indirect_object_view;
/* Physical: object-number WS generation WS obj WS value WS endobj.
 * Reference: object-number WS generation WS R (52), not a physical offset.
 * PDF 2.0 resolved errata: object number is unsigned decimal, nonzero,
 * no leading zero or plus sign; generation likewise, except single 0.
 * Do not accept ordinary signed integer grammar for object identifiers.
 * Legacy permissive tokenization is not strict conformance. [S03,G01-G04]
 * Example "12 0 R" = 31 32 20 30 20 52. Resolve using current revision xref.
 * Undefined reference is treated as null by PDF semantics; report it when
 * required by a schema. Replacing an object need not increment generation;
 * generations distinguish reuse after freeing, NOT incremental revision IDs.
 */

typedef struct pdf_stream_view {
    const pdf_stream_layout *layout; /* aliases raw_stream->as.stream.layout */
    const pdf_value *raw_stream; /* canonical generic stream value */
    pdf_ref id;
    const pdf_value *length_value;   /* nonnegative integer or reference */
    const pdf_value *filter_value;   /* name or ordered array of names */
    const pdf_value *decode_parms;   /* dictionary, array, null/absent */
    const pdf_value *external_file;  /* /F, legacy external stream source */
    const pdf_value *external_filters; /* /FFilter: name or array */
    const pdf_value *external_decode_parms; /* /FDecodeParms */
    const pdf_value *decoded_length_hint; /* /DL: nonnegative integer */
    pdf_optional_u64 declared_length; /* resolved /Length, if valid */
    pdf_parse_origin extent_origin; /* raw_data.length may be recovered */
    pdf_optional_span opening_extra_bytes; /* nonconforming gap, if any */
} pdf_stream_view;
/* A stream is always an indirect object. Data starts immediately after
 * opening EOL. The encoded extent includes filter end markers, if any.
 * An EOL before endstream is recommended and not counted in /Length unless
 * part of the actual payload. If payload ends in EOL do not strip it.
 * Resolve /Length first, bounds-check, then validate endstream at the
 * expected boundary. Raw bytes can be ANY 00..FF including keyword text.
 * Do not locate extent by unrestricted search for endstream/endobj.
 * /F (if present) selects external data: ignore in-file payload for decoding,
 * but /Length still counts those in-file bytes (typically 0); FFilter and
 * FDecodeParms govern external data. Do not automatically open paths or
 * make network requests. [S03,G05]
 * MuPDF tolerates spaces after stream and CR-only opening EOL; PDFium can
 * recover a missing/wrong length from boundary searches. Record these as
 * recovery, not conforming stream syntax. [G01,G03,G04]
 * /DL is a decoded-length hint, not a trusted allocation size. Filter order is the decoding order; encryption
 * usually removed before decoding unless an explicit /Crypt filter applies.
 */

/* ===== 4. CROSS-REFERENCE, TRAILERS AND REVISIONS [S01-S04,S08,G04,G06-G08] ====== */
typedef enum pdf_xref_kind {
    PDF_XREF_FREE = 0, PDF_XREF_IN_USE = 1, PDF_XREF_COMPRESSED = 2
} pdf_xref_kind;
typedef struct pdf_xref_entry {
    uint64_t object_number;  /* implicit from /Index or subsection */
    uint64_t type;           /* 0,1,2; retain unknown type for diagnostics */
    uint64_t field2;         /* next-free / file offset / object-stream ID */
    uint64_t field3;         /* generation / generation / zero-based index */
    pdf_located_span source; /* file record OR decoded xref record */
    pdf_parse_origin origin; /* declared record, repaired, synthesized */
    pdf_optional_u64 resolved_file_offset; /* type 1 only; corrected physical
                                             offset if reader applies bias */
} pdf_xref_entry;
typedef struct pdf_xref_range {
    uint64_t first_object, count; /* ASCII pair or parsed /Index pair */
    pdf_optional_located_span source; /* subsection header or /Index token pair */
} pdf_xref_range;
typedef struct pdf_xref_table_view {
    const pdf_xref_table_layout *layout;
    const pdf_xref_range *subsections; size_t subsection_count;
    const pdf_xref_entry *entries; size_t entry_count;
} pdf_xref_table_view;
typedef struct pdf_trailer_view {
    const pdf_trailer_layout *layout; /* NULL for stream-based trailer; use stream layout */
    const pdf_value *raw_dictionary; /* original entries, before merging */
    uint64_t size;          /* /Size = highest object no. + 1, not bytes */
    pdf_ref root;           /* /Root -> catalog, required effective trailer */
    const pdf_value *root_value; /* original /Root, NULL if absent locally */
    const pdf_value *info;  /* /Info: optional dictionary; indirect in PDF 1.x, direct allowed by corrected 2.0 */
    const pdf_value *encrypt; /* /Encrypt, security handler dictionary */
    const pdf_value *id;    /* /ID [string string]; required if encrypted */
    pdf_optional_u64 prev;  /* /Prev: previous xref absolute file offset */
    pdf_optional_u64 xref_stm; /* /XRefStm: hybrid supplementary xref offset */
} pdf_trailer_view;
/* /ID first byte string identifies original file, second current revision;
 * typically 16 bytes each; not a universal hash or fixed-width wire field.
 * /Size should not decrease across updates. Sparse subsections allowed;
 * avoid allocating /Size entries without resource limits. /Root, /Encrypt,
 * /Info, /ID semantics are revision-aware; validate effective trailer.
 */

typedef struct pdf_revision_tail_view {
    const pdf_revision_tail_layout *layout;
    uint64_t xref_offset; /* declared startxref target, before recovery */
    pdf_optional_u64 resolved_xref_offset;
} pdf_revision_tail_view;
/* Classic tail: trailer EOL <<...>> EOL startxref EOL offset EOL %%EOF.
 * Xref-stream tail: no separate trailer keyword/dictionary needed.
 * ISO expects EOF marker on final line. Legacy reader search tolerance
 * (often last 1024 bytes) is not a file-validity rule or sufficient parser.
 * Multiple %%EOF markers can be legitimate incremental revisions; a marker
 * inside opaque data or a comment is not proof of a revision. Verify the
 * associated startxref and target. Preserve trailing junk as evidence.
 */

typedef struct pdf_xref_stream_view {
    pdf_stream_view stream;    /* /Type /XRef */
    pdf_trailer_view trailer;  /* same dictionary contains trailer entries */
    uint64_t w[3];             /* /W [w0 w1 w2], octets per field */
    const pdf_xref_range *index; size_t index_count; /* default [0 /Size] */
    pdf_located_span decoded_records; /* after filter/predictor decoding */
    const pdf_value *raw_w, *raw_index; /* actual arrays, before defaults */
} pdf_xref_stream_view;
/* WIRE (decoded): [type: w0 bytes][field2: w1][field3: w2] repeated.
 * Each field is unsigned BIG-ENDIAN; leftmost octet holds most significant
 * bits. No separators, alignment or object-number column. /W required;
 * width 0 omits the field, default type=1, other omitted fields=0 (check
 * validity for that type; zero offset isn't a valid ordinary object).
 * /Index pairs: increasing, nonoverlapping object ranges; default [0 Size].
 * Type 0: field2 next-free object, field3 generation.
 * Type 1: field2 absolute physical offset, field3 generation.
 * Type 2: field2 containing /ObjStm object number, field3 index (NOT offset).
 * Other type values are undefined in core PDF; treated as null reference
 * according to spec; retain for analysis and check applicable extension.
 * Example /W [1 4 2], decoded bytes 01 00 00 01 2C 00 00 -> in-use at
 * file byte 300, generation 0. 02 00 00 00 0A 00 03 -> object stream 10,
 * member index 3. Stride = 7. These may not appear literally on disk.
 * Cross-reference stream itself is not encrypted; keys necessary to read
 * it must be directly available per ISO restrictions. No /Crypt filter.
 * Check sum(W), sum(count), products and decoded extent before allocation.
 * The three /W widths and each /Index number must be direct integers;
 * /Size and other bootstrap keys cannot depend on unresolved xref data.
 * Zero total stride still requires independent count/resource limits; some
 * readers skip such streams. MuPDF limits widths to eight octets as a
 * recovery policy; do not silently clamp and change record alignment.
 * [G04,G06,G07]
 */
static inline int pdf_read_be_u64(const uint8_t *p, size_t n, uint64_t *out) {
    uint64_t v = 0; size_t i;
    if (!out || (!p && n)) return 0;
    for (i = 0; i < n; ++i) {
        if (v > (UINT64_MAX >> 8)) return 0;
        v = (v << 8) | p[i];
    }
    *out = v; return 1;
}
/* Caller must establish that p points to n readable bytes. This supports
 * leading-zero widths >8 if the value fits; no unaligned native loads. */

typedef enum pdf_revision_index_kind {
    PDF_REV_CLASSIC, PDF_REV_STREAM, PDF_REV_HYBRID
} pdf_revision_index_kind;
typedef struct pdf_revision_view {
    pdf_revision_index_kind kind;
    pdf_span physical_revision; /* logical attribution; may include gaps */
    pdf_revision_tail_view tail;
    pdf_trailer_view trailer;
    const pdf_xref_entry *entries; size_t entry_count;
    pdf_optional_span classic_index_span, stream_index_span; /* both in hybrid */
    pdf_parse_origin origin;
} pdf_revision_view;
typedef struct pdf_file_view {
    const pdf_file_layout *layout;
    uint8_t header_major, header_minor; /* numeric values, not ASCII */
    uint8_t effective_major, effective_minor; /* header + catalog version */
    pdf_optional_u64 reader_offset_base; /* observed nonstandard offset bias;
                                           never redefine physical offset 0 */
    int xref_recovered; /* effective index contains reconstructed records */
    const pdf_revision_view *revisions; size_t revision_count;
    /* parser may store all physical objects separately from effective map */
    const pdf_indirect_object_view *objects; size_t object_count;
} pdf_file_view;
/* Nonlinearized layout:
 *  header | object bodies | xref | trailer | startxref | %%EOF
 *         | appended objects | new xref | new trailer | startxref | %%EOF ...
 * Xref stream replaces table+trailer, hybrid uses both. Read final validated
 * startxref; merge newer entries over older by object number, including
 * free entries, and resolve generation at lookup. A hybrid supplemental
 * stream takes precedence over corresponding classic entries in that
 * revision; follow the classic trailer's /Prev chain (see qpdf notes on
 * ambiguous supplemental /Prev). Other engines can differ on conflicts
 * and supplemental /Prev handling. Keep both original indexes and record
 * the selected policy. Some readers apply a header-relative offset bias
 * to prefixed files; report declared and actual offsets separately.
 * [G04,G06-G08] Detect cycles and inconsistent offsets;
 * linearized layout has special ordering, so do not universally require
 * /Prev < current offset. Old object bytes remain; deletion/redaction in
 * logical state is not secure erasure. Preserve historical revisions.
 */

/* ===== 5. OBJECT STREAMS (PDF 1.5+) [G04,G06-G08] ================================ */
typedef struct pdf_objstm_member {
    const pdf_objstm_member_layout *layout; /* in the owning decoded buffer */
    uint64_t decoded_buffer_id; /* same buffer as containing object stream */
    uint64_t object_number;
    uint64_t relative_offset; /* relative to /First */
} pdf_objstm_member;
typedef struct pdf_object_stream_view {
    pdf_stream_view stream;  /* /Type /ObjStm */
    uint64_t n;              /* /N: count of embedded objects */
    uint64_t first;          /* /First: decoded byte offset of first object */
    const pdf_value *extends; /* /Extends optional indirect /ObjStm ref */
    pdf_located_span decoded_payload; /* buffer containing all member layouts */
    const pdf_objstm_member *members; size_t member_count;
} pdf_object_stream_view;
/* Decoded layout: N pairs of ASCII integers (object no, relative offset)
 * then N values. /First separates the header and values. Member absolute
 * offset in decoded buffer = First + relative_offset; first relative 0.
 * No obj/endobj wrappers or embedded stream objects. Generation always 0.
 * Objects with nonzero generation, the encryption dictionary, and an
 * indirect /Length of an object stream cannot be embedded; streams are
 * prohibited as members. Linearized documents additionally restrict page
 * objects, catalog and linearization dictionary. [S08,G08]
 * /Extends describes collections, not a chain of physical byte offsets.
 * Validate member counts, order, non-overlap, bounds, xref type-2 index and
 * member object number. Encrypted object stream is decrypted as a whole;
 * do not decrypt each contained string again. */

/* ===== 6. STREAM FILTERS AND EXTERNAL CODEC FORMATS [S01,S03,S10-S13,G05,G09-G11] == */
typedef enum pdf_filter_kind {
    PDF_FILTER_ASCII_HEX, PDF_FILTER_ASCII85, PDF_FILTER_LZW,
    PDF_FILTER_FLATE, PDF_FILTER_RUN_LENGTH, PDF_FILTER_CCITT_FAX,
    PDF_FILTER_JBIG2, PDF_FILTER_DCT, PDF_FILTER_JPX, PDF_FILTER_CRYPT,
    PDF_FILTER_UNKNOWN,
    PDF_FILTER_BROTLI /* PDF 2.0 extension, not ISO 32000-2 core [G09,G10] */
} pdf_filter_kind;
typedef struct pdf_filter_stage_view {
    pdf_filter_kind kind;
    const pdf_value *name; /* original name including any abbreviation */
    const pdf_value *parameters; /* matching DecodeParms item */
    pdf_located_span input, output; /* one buffer per transformation stage */
} pdf_filter_stage_view;
/* Canonical /Filter names and inline-image abbreviations where defined:
 * ASCIIHexDecode (AHx), ASCII85Decode (A85), LZWDecode (LZW),
 * FlateDecode (Fl), RunLengthDecode (RL), CCITTFaxDecode (CCF),
 * DCTDecode (DCT), JBIG2Decode, JPXDecode, Crypt.
 * BrotliDecode is a published PDF 2.0 extension (RFC 7932), with optional
 * predictor parameters. Check extension declaration; no zlib wrapper.
 * Some readers accept extra abbreviated names and tolerate abbreviations
 * outside inline images. Do not promote those to core syntax. [G09,G10]
 * No /Filter = raw data (possibly encrypted). /DecodeParms array positions
 * align with filter array; null means default. A filter stream is its own
 * grammar, not scanned using PDF delimiters. Do not guess from first bytes.
 * Legacy LZW and other deprecated features remain relevant for old files.
 *
 * ASCIIHexDecode: 0-9,A-F,a-f, PDF whitespace; 3E ends data. No opening
 * 3C delimiter; odd last digit padded with zero. Not a PDF hex-string token.
 * ASCII85Decode: chars 21..75 base85 values 0..84. Groups of 5 -> 4 bytes
 * big-endian; PDF whitespace ignored; 7A ('z') abbreviates four zeros only at group boundary.
 * 7E 3E (~>) terminates (adjacent octets, no whitespace between); final 2..4 chars yield 1..3 bytes, one invalid.
 * No <~ prefix in PDF stream. Reject arithmetic overflow/invalid groups.
 * RunLengthDecode: control 00..7F -> copy control+1 next bytes;
 * 81..FF -> repeat following byte 257-control times; 80 -> end of data.
 * LZWDecode: MSB-first codes 9..12 bits; 256 clear, 257 EOD, dictionary
 * starts at 258, literals 0..255; /EarlyChange = 0 or 1 (default 1),
 * controls code-width transition; validate dictionary references and EOD.
 * FlateDecode: zlib wrapper (RFC1950), not gzip or raw DEFLATE by default.
 */
typedef struct pdf_wire_zlib_header {
    uint8_t cmf; /* bits 0..3 CM=8 DEFLATE; bits 4..7 CINFO<=7 window */
    uint8_t flg; /* bits 0..4 FCHECK; bit 5 FDICT; bits 6..7 FLEVEL */
} pdf_wire_zlib_header;
#define PDF_ZLIB_CM_MASK       0x0Fu
#define PDF_ZLIB_CINFO_MASK    0xF0u
#define PDF_ZLIB_FCHECK_MASK   0x1Fu
#define PDF_ZLIB_FDICT_MASK    0x20u
#define PDF_ZLIB_FLEVEL_MASK   0xC0u
/* (CMF*256 + FLG) % 31 == 0. FDICT means a 4-byte big-endian DICTID
 * follows; RFC supports this, but ordinary PDF Flate data has no external
 * preset dictionary supplied by the PDF filter. Reject unsupported cases.
 * Window size = 2^(CINFO+8) bytes. FLEVEL=0..3 compression-level hint.
 * Typical 78 01 / 78 9C / 78 DA, not mandatory magic. Last 4 octets of
 * the zlib member are Adler-32 (big-endian, uncompressed output, not crypto).
 * DEFLATE: each block starts with 1 bit BFINAL then 2 bits BTYPE, packed
 * from LSB of bytes. BTYPE 0=stored (align to byte; LEN, NLEN little-endian
 * 16-bit complements); 1=fixed Huffman; 2=dynamic Huffman; 3=reserved.
 * Huffman codes transmit most-significant code bit first, unlike ordinary
 * DEFLATE bit fields. Dynamic headers: HLIT 5 bits (+257), HDIST 5 (+1),
 * HCLEN 4 (+4); subsequent code-length alphabet per RFC1951. Literal/length
 * codes 0..255 literal, 256 end block, 257..285 length; distances 0..29
 * valid, others reserved. Use RFC1951 for extra-bit tables and tree rules.
 */
typedef struct pdf_wire_deflate_stored_lengths {
    uint8_t len_le[2]; uint8_t nlen_le[2]; /* only after byte alignment */
} pdf_wire_deflate_stored_lengths;
typedef struct pdf_predictor_parameters {
    uint32_t predictor; /* /Predictor default 1; 2 TIFF; 10..15 PNG */
    uint32_t colors;    /* /Colors default 1 */
    uint32_t bits_per_component; /* /BitsPerComponent default 8 */
    uint64_t columns;  /* /Columns default 1 */
    uint8_t early_change; /* LZW /EarlyChange only */
} pdf_predictor_parameters;
/* Predictor 1: no postprocessing. 2: TIFF horizontal differencing of
 * samples (modulo 2^BPC, previous pixel same component). 10..15: PNG
 * prediction; each decoded row starts with filter octet 0=None, 1=Sub,
 * 2=Up, 3=Average, 4=Paeth. 10..14 indicate writer preference, 15 optimum;
 * use actual row byte per ISO. Row bytes = ceil(Columns*Colors*BPC/8),
 * PNG bpp = max(1,ceil(Colors*BPC/8)); first row's prior row is zero.
 * PNG reconstruction adds prediction modulo 256; not a PNG file/chunk.
 * BPC permitted: 1,2,4,8 and 16 (PDF 1.5+), distinct from image BPC.
 * Predictor >1 is required for this parameter. [S03,G05,G11]
 */
typedef struct pdf_ccitt_parameters {
    int64_t k; /* /K: <0 Group 4 2D, 0 Group 3 1D, >0 mixed 1D/2D */
    uint64_t columns, rows; /* defaults 1728, 0 (not specified) */
    int end_of_line, encoded_byte_align, end_of_block, black_is_1;
    uint64_t damaged_rows_before_error;
} pdf_ccitt_parameters;
/* CCITTFaxDecode: MSB-first variable-length run/mode codes, ITU-T T.4/T.6;
 * EOL 000000000001 when applicable; termination depends on K/EndOfBlock.
 * Defaults EndOfLine=false, EncodedByteAlign=false, EndOfBlock=true,
 * BlackIs1=false, DamagedRowsBeforeError=0. Not a TIFF wrapper.
 * JBIG2Decode: embedded JBIG2 segments, optional /JBIG2Globals stream.
 * Segment numbers/lengths are big-endian; flags and referred-to segments
 * determine variable header layout; see T.88 / ISO 14492. Do not expect
 * standalone JBIG2 file magic or assume a fixed segment size.
 * DCTDecode: JPEG codestream (T.81 / ISO 10918-1). FF D8 SOI, FF D9 EOI;
 * FF marker, most segments have 2-byte BE length including length field;
 * FF 00 byte stuffing in entropy data; FF D0..D7 restart markers.
 * /ColorTransform controls interpretation where applicable; no JFIF/Exif
 * requirement. JPXDecode: JPEG 2000 (T.800 / ISO 15444-1 and Part 2);
 * PDF specifies a full JPX file structure (JP2/JPX boxes, BE). The inner
 * codestream starts FF 4F (SOC); a bare codestream accepted by some
 * decoders is not the specified JPX file envelope. Color space,
 * component precision and alpha can derive from codestream; consult ISO.
 * Crypt: /Name in filter params selects crypt filter (default Identity);
 * not a general compression method. Respect security-handler rules.
 */

typedef struct pdf_dct_parameters {
    const pdf_value *color_transform; /* /ColorTransform: 0 or 1, optional */
} pdf_dct_parameters;
typedef struct pdf_jbig2_parameters {
    const pdf_value *globals; /* /JBIG2Globals: indirect globals stream */
} pdf_jbig2_parameters;
typedef struct pdf_crypt_parameters {
    const pdf_value *name; /* /Name, default /Identity */
} pdf_crypt_parameters;
typedef struct pdf_wire_zlib_adler32 { uint8_t checksum_be[4]; } pdf_wire_zlib_adler32;
typedef struct pdf_wire_jpeg_segment_prefix {
    uint8_t ff; uint8_t marker; uint8_t length_be[2];
} pdf_wire_jpeg_segment_prefix; /* ONLY markers that carry length */
typedef struct pdf_wire_jp2_box_prefix {
    uint8_t length_be[4]; uint8_t type[4];
} pdf_wire_jp2_box_prefix;
/* JP2 box LBox=1: 8-byte XLBox follows; LBox=0: extends to end of file;
 * otherwise length includes header. A codestream inside a box has its
 * own marker grammar, not nested JP2 box headers. */

/* ===== 7. ENCRYPTION AND SIGNATURES [S01-S04,S14-S17,G12-G14] =============== */
typedef struct pdf_encryption_view {
    const pdf_value *filter;    /* /Filter /Standard or public-key handler */
    const pdf_value *subfilter; /* handler-specific name */
    int64_t v, r;             /* /V algorithm, /R standard handler revision */
    pdf_optional_u64 length_bits; /* /Length, context-sensitive units */
    uint32_t permissions;     /* /P signed decimal integer -> 32-bit mask */
    const pdf_value *o, *u, *oe, *ue, *perms; /* decoded strings */
    const pdf_value *cf, *stmf, *strf, *eff; /* crypt filter declarations */
    int encrypt_metadata; /* /EncryptMetadata defaults true */
    const pdf_value *recipients; /* /Recipients, public-key handler */
    const pdf_value *raw_permissions; /* original /P signed integer */
} pdf_encryption_view;
typedef struct pdf_crypt_filter_view {
    const pdf_value *name; /* key in /CF dictionary */
    const pdf_value *cfm; /* /CFM algorithm name, default /None */
    const pdf_value *auth_event; /* /AuthEvent /DocOpen or /EFOpen */
    pdf_optional_u64 length_bytes; /* /Length in applicable handler units */
    const pdf_value *recipients; /* public-key recipient string(s) */
    const pdf_value *encrypt_metadata; /* public-key crypt filter option */
} pdf_crypt_filter_view;

/* /V=1 R=2 RC4-40; V=2 R=3 variable RC4 (40..128 bits);
 * V=3 legacy unpublished; V=4 R=4 crypt filters (V2 RC4 or AESV2 AES-128);
 * V=5 R=5 obsolete Adobe extension, R=6 current AES-256 standard handler.
 * /CFM /None, /V2, /AESV2, /AESV3; /AESV4 is ISO/TS 32003 AES-GCM.
 * /Identity selects no encryption; /StmF and /StrF default Identity;
 * /EFF defaults to /StmF. Crypt filter /AuthEvent defaults /DocOpen.
 * qpdf and MuPDF apply differing repairs to bad key lengths; preserve raw
 * values and do not infer validity from successful decryption. [G12,G13]
 * Public-key handler /Recipients and SubFilter require separate rules;
 * standard-handler /R, /O, /U, /P assumptions do not universally apply.
 * Encryption dictionary /Length is in bits; crypt filter /Length in bytes
 * under the standard rules (legacy implementations vary). Check handler.
 * R<=4: /O and /U 32 decoded bytes each. R=5/6: /O and /U 48 bytes each
 * (32-byte hash, 8-byte validation salt, 8-byte key salt); /OE and /UE
 * 32-byte encrypted file keys; /Perms 16-byte encrypted block.
 * R=6 decrypted Perms: bytes 0..3 little-endian /P, 4..7 FF, byte 8
 * ASCII T/F metadata flag, bytes 9..11 ASCII adb, bytes 12..15 random.
 * These are decoded string lengths, not lengths of their hex notation.
 * Strings and streams are normally encrypted, structural tokens are not.
 * Exceptions include xref streams, encryption dictionary strings, trailer
 * IDs, signature Contents, and metadata when excluded by handler rules.
 * RC4 ciphertext is same length as plaintext, no IV wrapper. AES-CBC
 * strings/streams: 16-byte IV followed by ciphertext in 16-byte blocks;
 * PKCS#7 padding 1..16 bytes, even if plaintext already block-aligned.
 * R>=5 file key wrapping and /Perms are special cases, not normal streams.
 * ISO/TS 32003 AES-GCM object data: 12-byte IV | ciphertext | 16-byte tag;
 * no CBC padding. Verify authentication before trusting plaintext.
 * ISO/TS 32004 adds integrity protection for encrypted PDF documents;
 * follow that extension's normative MAC rules; CBC alone is not integrity.
 */


/* /P masks: PDF bit 1 = least-significant bit. A set permission allows
 * operation; reserved bits follow R-specific constraints. Bits 1,2=0;
 * bits 7,8 and 13..32=1; for R=2 bits 9..12 reserved/set as well.
 * Accessibility bit 10 no longer restricts accessibility in modern PDF.
 * R>=3 bit 12 only meaningful in conjunction with print bit 3.
 */
#define PDF_PERM_PRINT          PDF_BIT(3)
#define PDF_PERM_MODIFY         PDF_BIT(4)
#define PDF_PERM_COPY           PDF_BIT(5)
#define PDF_PERM_ANNOTATE       PDF_BIT(6)
#define PDF_PERM_FILL_FORMS     PDF_BIT(9)
#define PDF_PERM_ACCESSIBILITY  PDF_BIT(10)
#define PDF_PERM_ASSEMBLE       PDF_BIT(11)
#define PDF_PERM_HIGHRES_PRINT  PDF_BIT(12)
#define PDF_PERM_RESERVED_ZERO  UINT32_C(0x00000003)
#define PDF_PERM_RESERVED_ONE   UINT32_C(0xFFFFF0C0)
#define PDF_PERM_R2_RESERVED_ONE UINT32_C(0xFFFFFFC0)
/* /P=-4 -> unsigned 0xFFFFFFFC; raw ASCII token 2D 34, NOT four FF bytes. */

typedef struct pdf_signature_range { uint64_t offset, length; } pdf_signature_range;
typedef struct pdf_signature_view {
    const pdf_value *filter, *subfilter; /* signature handler/encoding */
    const pdf_signature_range *byte_ranges; size_t range_count;
    pdf_span contents_token; /* original physical signature string token */
    pdf_located_span decoded_contents; /* signature bytes in separate buffer */
    const pdf_value *reference; /* transform methods /DocMDP, /FieldMDP */
    const pdf_value *type; /* /Sig or /DocTimeStamp, context-dependent */
    const pdf_value *name, *m, *location, *reason, *contact_info;
    const pdf_value *cert, *prop_build, *prop_auth_time, *prop_auth_type;
    const pdf_value *changes; /* legacy /Changes array */
    const pdf_value *raw_byte_range; /* preserve invalid or unresolved values */
} pdf_signature_view;
/* /Type /Sig (optional in ordinary signature dictionary); /DocTimeStamp
 * for document timestamps. Signature field /FT /Sig, /V points to signature
 * dictionary. /M signing time is metadata, not a trusted timestamp. [G14]
 * /ByteRange is an array of ASCII offset/length pairs referring to original
 * file bytes. Common detached signing form has two pairs, covering entire
 * signed revision except the Contents token. /Contents is usually hex
 * encoded CMS/PKCS#7 bytes, with possible reserved zero padding. Typical
 * /SubFilter names: adbe.pkcs7.detached, ETSI.CAdES.detached,
 * ETSI.RFC3161 (timestamp), legacy adbe.pkcs7.sha1 and adbe.x509.rsa_sha1.
 * ASN.1 DER TLV is a separate grammar: tag class bits 7..6, constructed
 * bit 5, tag number bits 4..0 (31 -> extended tag); length MSB 0 means
 * short form 0..127, MSB 1 means following length octets in long form.
 * DER uses definite minimal lengths, CMS may have encoding-specific rules.
 * Validate range arithmetic, ordering, coverage, exact Contents gap,
 * certificate/trust/time policy, transform permissions and subsequent
 * revisions separately. Valid cryptography does not prove current content
 * matches signed revision. Hash original bytes, not normalized objects.
 * ISO/TS 32001/32002 define newer hash/signature extensions; see S17.
 */

/* ===== 8. LINEARIZATION (Annex F) [S01,S03,S18,G15] ===================== */
typedef struct pdf_linearization_view {
    pdf_span dictionary; /* first indirect object, within first 1024 bytes */
    double linearized;  /* /Linearized normally 1.0 */
    uint64_t l;         /* /L full file length in octets */
    pdf_span primary_hint_object; /* /H [offset length ...], physical */
    pdf_optional_span overflow_hint_object; /* optional second pair */
    uint64_t o;         /* /O first-page object number */
    uint64_t e;         /* /E end offset of first-page section */
    uint64_t n;         /* /N page count */
    uint64_t t;         /* /T main xref entry location per Annex F */
    pdf_optional_u64 p; /* /P first page number, zero-based, default 0 */
} pdf_linearization_view;
/* Linearized ordering includes first-page xref/trailer near start and main
 * xref near end. /T for classic table locates the first entry for object 0;
 * for xref streams consult Annex F's special rules. Hint stream offsets
 * are not identical to ordinary xref offsets; some are calculated as if
 * the primary hint stream were absent. Apply Annex F adjustment rules.
 * /H lengths refer to whole hint objects including overhead. Hint stream
 * dictionary /S gives decoded offset of shared-object hint table. Optional
 * tables have other keys. Hint data can be filtered; it is not encrypted.
 * If /L differs from actual length (e.g. after update), linearization is
 * stale; use ordinary xref parsing. Hints are accelerators, not authority.
 */


/* Hint table data is unsigned MSB-first bit-packed; widths given by
 * headers are in BITS, not bytes. Zero width implies no stored bits.
 * Page fields are grouped by column across pages, not a C struct per page;
 * round each group to next byte per Annex F. Page fields: object count
 * delta, page length delta, shared count, shared identifiers, reference
 * numerators, content offset delta, content length delta. Shared groups:
 * length delta, signature-present bit, optional 128-bit MD5 resource
 * signature, object count minus one (see F.6). Zero-bit fields do not
 * constrain counts by stream size; independently bound pages/shared groups
 * against object counts and policy limits. [G15]
 * A resource signature is not a digital document signature. Optional thumbnail, generic,
 * extended generic and embedded-file hint tables: Annex F.4.3..F.4.6.
 */

/* ===== 9. DOCUMENT OBJECT MODEL AND CONTENT [S01-S07,S19,G09,G16-G18] =========== */
/* These structs map named dictionary entries, NOT byte order. Key order,
 * whitespace, direct/indirect forms, optional/default entries are variable.
 * Every unlisted entry remains represented by pdf_value dictionary entries.
 * Full type, allowed values, version predicates: Arlington TSV model.
 */
/* ===== 9.1. DOCUMENT INFORMATION AND METADATA [S01-S05,M01-M06] ===== */
typedef struct pdf_document_info_view {
    int indirect; /* 1 if /Info selects an indirect object; 0 if direct */
    pdf_ref id; /* valid only if indirect */
    const pdf_value *raw_dictionary; /* resolved dictionary; all original keys */
    const pdf_value *title;          /* /Title: text string */
    const pdf_value *author;         /* /Author: text string */
    const pdf_value *subject;        /* /Subject: text string */
    const pdf_value *keywords;       /* /Keywords: text string */
    const pdf_value *creator;        /* /Creator: text string */
    const pdf_value *producer;       /* /Producer: text string */
    const pdf_value *creation_date;  /* /CreationDate: date string */
    const pdf_value *mod_date;       /* /ModDate: date string */
    const pdf_value *trapped;        /* /Trapped: name, NOT Boolean */
} pdf_document_info_view;
/* ISO 32000-1, 14.3.3, Table 317: /Info references a document information
 * dictionary; corrected PDF 2.0 permits a direct dictionary as well. [S03]
 * The dictionary is not itself a fixed byte record or a stream.
 * /Author describes authorship; /Creator describes the source-document
 * application (where applicable); /Producer describes the PDF-writing tool.
 * These are independent assertions, not interchangeable identifiers.
 * In PDF 1.x the listed entries are generally optional; /ModDate is required
 * when the catalog contains /PieceInfo (apply the applicable version rules).
 * /Trapped (PDF 1.3+) is /True, /False or /Unknown; default /Unknown.
 * /CreationDate and /ModDate use PDF date-string syntax (see section 3).
 * Additional legacy/custom information entries use text strings under the
 * applicable schema. Retain unknown or invalid entries and original types.
 * PDF 2.0 deprecates information entries other than /CreationDate and
 * /ModDate in favor of XMP; preserve legacy entries for analysis. [M01,M02]
 * Absent metadata is not itself a parser failure. Distinguish a missing key,
 * explicit null, unresolved reference, invalid type and failed text decoding.
 * Do not replace missing values with inferred ones or treat a metadata claim
 * as proof of authorship, software identity, or creation/modification time.
 */

typedef struct pdf_metadata_stream_view {
    pdf_stream_view stream; /* indirect stream; layout and filters retained */
    const pdf_value *type;    /* /Type /Metadata */
    const pdf_value *subtype; /* /Subtype /XML for XMP */
    int decoded_payload_present; /* 0 if no complete decoded payload available */
    pdf_located_span decoded_payload; /* valid only when present; decoded XML bytes */
} pdf_metadata_stream_view;
/* ISO 32000-1, 14.3.2, Table 315: a metadata stream is an indirect stream
 * identified by /Type /Metadata and /Subtype /XML for XMP. The /Metadata
 * entry of the catalog is document-level metadata; pages, images, forms,
 * and other permitted objects can carry their own independent metadata.
 * Keep the owning object's identity and revision; do not treat arbitrary
 * object metadata as document-level metadata. Apply version/profile rules
 * for metadata streams, filters and encryption (including /EncryptMetadata).
 * Decode the stream before parsing its XML/RDF payload. The decoded span
 * identifies a separate buffer, never an assumed physical file position.
 * A present zero-length payload is distinct from an unavailable payload.
 * XMP uses XML/RDF, not PDF lexical strings or fixed binary fields.
 * Corrected PDF 2.0 requires UTF-8 for XMP in PDF; preserve original packet
 * bytes and wrapper, including any nonconforming encoding. [S03]
 * Resolve XML expanded names by namespace URI and local name, not by a
 * hard-coded prefix. Preserve unknown properties, arrays, language tags,
 * qualifiers, nested structures and conflicting/duplicate assertions.
 * Disable external entities, external DTDs and network resolution; bound XML
 * parsing resources. Namespace URIs are identifiers, not fetch instructions.
 * Report missing streams, malformed XML and decode failures separately.
 * Keep XMP and /Info values separate, including discrepancies and provenance;
 * any normalization or precedence is a version/profile or application rule.
 * XMP history is declared metadata, not the physical xref revision history.
 */
/* Common XMP namespaces and property types [M03-M06]. Prefixes below are
 * conventional notation only. These are decoded XML/RDF property names.
 *
 * pdf    http://ns.adobe.com/pdf/1.3/
 *   Producer      AgentName: PDF-writing tool
 *   Keywords      Text: keywords
 *   PDFVersion    Text: declared PDF version (not effective header version)
 *   Trapped       Boolean: trapping status (not the PDF /Trapped name)
 * xmp    http://ns.adobe.com/xap/1.0/
 *   CreatorTool   AgentName: first known creation tool
 *   CreateDate    Date: resource creation date/time
 *   ModifyDate    Date: resource modification date/time
 *   MetadataDate  Date: metadata modification date/time
 * dc     http://purl.org/dc/elements/1.1/
 *   creator       ordered array of ProperName: authors/creators
 *   title         language alternative: title
 *   description   language alternative: description (often maps to /Subject)
 * xmpMM  http://ns.adobe.com/xap/1.0/mm/
 *   DocumentID    GUID: document identifier
 *   InstanceID    GUID: particular saved instance identifier
 *   History       ordered array of ResourceEvent: recorded processing events
 *
 * XMP dates use XMP/ISO 8601 date syntax, not the PDF D: string convention.
 * XMP IDs are distinct from the trailer's /ID byte strings.
 * Array forms (rdf:Seq, rdf:Bag, rdf:Alt) and xml:lang qualifiers must not
 * be flattened into a single scalar without preserving the original values.
 */

/* ===== 9.2. CATALOG, PAGE TREE AND RESOURCES ======================== */
typedef struct pdf_catalog_view {
    pdf_ref pages; /* /Type /Catalog; /Pages required indirect page-tree root */
    const pdf_value *version, *extensions, *names, *dests, *outlines;
    const pdf_value *page_labels, *page_layout, *page_mode, *viewer_preferences;
    const pdf_value *open_action, *aa, *acroform, *metadata, *struct_tree_root;
    const pdf_value *mark_info, *lang, *oc_properties, *output_intents;
    const pdf_value *perms, *af, *collection, *uri;
    const pdf_value *threads, *spider_info, *piece_info, *legal;
    const pdf_value *requirements, *needs_rendering, *dss, *dpart_root;
    /* Named catalog entries: /Threads /SpiderInfo /PieceInfo /Legal
     * /Requirements /NeedsRendering /DSS /DPartRoot; version/profile-dependent. */
} pdf_catalog_view;
typedef struct pdf_page_tree_view {
    pdf_ref id;
    const pdf_value *parent; /* /Parent (except root) */
    const pdf_value *kids;   /* /Kids array of refs to /Pages or /Page */
    uint64_t count;         /* /Count descendant leaf pages, not kids count */
    const pdf_value *resources, *media_box, *crop_box, *rotate;
} pdf_page_tree_view;
typedef struct pdf_page_view {
    pdf_ref id, parent; /* /Type /Page */
    const pdf_value *resources, *contents, *annots, *aa;
    const pdf_value *media_box, *crop_box, *bleed_box, *trim_box, *art_box;
    const pdf_value *rotate, *user_unit, *group, *metadata, *af;
    const pdf_value *last_modified, *box_color_info, *thumb, *b, *dur, *trans;
    const pdf_value *piece_info, *struct_parents, *id_value, *pz, *separation_info;
    const pdf_value *tabs, *template_instantiated, *pres_steps, *vp;
    const pdf_value *output_intents, *dpart;
    /* /LastModified /BoxColorInfo /Thumb /B /Dur /Trans /PieceInfo
     * /StructParents /ID /PZ /SeparationInfo /Tabs /TemplateInstantiated
     * /PresSteps /VP /OutputIntents /DPart. Version-dependent. [G16] */
} pdf_page_view;
/* Page boxes are [llx lly urx ury] numbers in user-space units. UserUnit
 * default 1 (1/72 inch). Rotate default 0, integer multiple of 90.
 * Resources, MediaBox, CropBox, Rotate can inherit from /Pages ancestors;
 * verify effective values. Contents = stream or array of streams in order;
 * a missing Contents may describe a blank page. Resource categories:
 * /ExtGState /ColorSpace /Pattern /Shading /XObject /Font /Properties;
 * /ProcSet is legacy. Resource names resolve locally, not global IDs.
 * Content streams: operand sequence followed by case-sensitive operator;
 * no indirect references or stream objects as ordinary content operands.
 * Inline images use BI ... ID ... EI, with a separate binary data state.
 * BX/EX compatibility sections have special unknown-operator semantics.
 * Graphics: q/Q stack; cm matrix (6 numbers); m/l/c/v/y/h/re paths;
 * S,s,f,F,f*,B,B*,b,b*,n painting; W/W* clipping; w,J,j,M,d line state;
 * CS/cs, SC/SCN/sc/scn, G/g, RG/rg, K/k color; gs state; sh shading.
 * Text: BT/ET; Tf font+size; Tc,Tw,Tz,TL,Tr,Ts state; Td,TD,Tm,T*;
 * Tj,TJ, single quote and double quote show glyph codes/positioning.
 * Do invokes named XObject; BMC/BDC/EMC marked content; MP/DP points.
 * Operator arity and context from ISO clauses 8/9 and Annex A, not C ABI.
 */
typedef struct pdf_resource_dictionary_view {
    const pdf_value *raw_dictionary; /* resolved dictionary, all original keys */
    const pdf_value *ext_gstate;  /* /ExtGState: named graphics states */
    const pdf_value *color_space; /* /ColorSpace: named color spaces */
    const pdf_value *pattern;     /* /Pattern: named patterns */
    const pdf_value *shading;     /* /Shading: named shadings */
    const pdf_value *xobject;     /* /XObject: named external objects */
    const pdf_value *font;        /* /Font: named fonts */
    const pdf_value *properties; /* /Properties: named property lists */
    const pdf_value *proc_set;    /* /ProcSet: array of names, legacy */
} pdf_resource_dictionary_view;
/* ISO 32000-1, 7.8.3, Table 34: resource categories other than /ProcSet
 * contain dictionaries mapping local PDF names to objects of the applicable
 * category; preserve direct/indirect forms and original name tokens.
 * /ProcSet is a legacy array, considered unnecessary since PDF 1.4 and
 * deprecated in PDF 2.0; it is not a name map. [S03]
 * Resolve names within the applicable content resource context, not globally.
 * Page resources may be inherited from the page tree; Form XObjects, Type3
 * fonts and patterns have context-specific resource rules. Preserve the
 * source dictionary separately from any effective/inherited resource view.
 * A content operator's name operand refers to a resource key, not necessarily
 * the object's /Name or a font's /BaseFont. Compare decoded name bytes;
 * retain raw #HH escape spelling, case and original dictionary order.
 */
typedef struct pdf_content_operation_view {
    const pdf_content_operation_layout *layout; /* decoded content buffer */
    uint64_t decoded_buffer_id; /* PDF_BUFFER_CONTENT */
    const pdf_value *operands; size_t operand_count;
} pdf_content_operation_view;
typedef struct pdf_inline_image_view {
    const pdf_inline_image_layout *layout;
    uint64_t decoded_buffer_id; /* PDF_BUFFER_CONTENT */
    const pdf_value *dictionary; /* parsed inline key/value pairs */
    pdf_parse_origin extent_origin; /* codec/dimensions or recovery heuristic */
} pdf_inline_image_view;
/* BI=42 49, ID=49 44, EI=45 49. Inline dictionary has no << >> wrapper.
 * ID followed by one whitespace delimiter (special filter rules apply).
 * EI requires proper lexical boundary. For binary data, use dimensions or
 * codec extent and validate operator context; blindly searching EI fails.
 * Abbrev keys: W Width, H Height, BPC BitsPerComponent, CS ColorSpace,
 * D Decode, DP DecodeParms, F Filter, IM ImageMask, I Interpolate.
 * Abbrev colors G DeviceGray, RGB DeviceRGB, CMYK DeviceCMYK, I Indexed.
 */
typedef struct pdf_image_view {
    pdf_stream_view stream; /* /Type /XObject /Subtype /Image */
    uint64_t width, height;
    uint32_t bits_per_component;
    const pdf_value *color_space, *decode, *mask, *smask, *smask_in_data;
    int image_mask, interpolate; /* /ImageMask and /Interpolate default false */
    const pdf_value *intent, *alternates, *name, *struct_parent, *id_value;
    const pdf_value *opi, *metadata, *oc, *af;
    /* /Intent /Alternates /Name /StructParent /ID /OPI /Metadata /OC /AF */
} pdf_image_view;
/* Samples usually MSB-first, interleaved by pixel/component, rows byte
 * aligned. Unfiltered row bytes ceil(width*components*BPC/8). BPC 1,2,4,
 * 8,16 as permitted by image kind/version; JPX can supply own precision.
 * ImageMask=true: 1-bit stencil, no normal ColorSpace. /Decode array maps
 * sample range to component domain; do not assume grayscale polarity.
 * /SMask separate image alpha or /SMaskInData (JPX). Indexed lookup is
 * byte-string/stream with component values; ICCBased profile is a stream
 * in ICC format; DeviceN/Separation uses tint transform functions.
 */
typedef struct pdf_form_xobject_view {
    pdf_stream_view stream; /* /Subtype /Form */
    const pdf_value *bbox, *matrix, *resources, *group, *oc;
    const pdf_value *form_type, *ref, *metadata, *piece_info, *last_modified;
    const pdf_value *struct_parent, *struct_parents, *opi, *name, *af;
    /* /FormType defaults 1; /Matrix defaults identity; /BBox required. */
} pdf_form_xobject_view;
typedef struct pdf_font_view {
    const pdf_value *subtype, *base_font, *encoding, *to_unicode;
    const pdf_value *descendant_fonts, *font_descriptor, *widths;
    const pdf_value *first_char, *last_char, *w, *dw, *w2, *dw2;
    const pdf_value *char_procs, *font_matrix, *cid_to_gid_map;
    const pdf_value *name, *font_bbox, *resources, *cid_system_info;
} pdf_font_view;
typedef struct pdf_font_descriptor_view {
    const pdf_value *font_name, *font_family, *font_stretch, *font_weight;
    uint32_t flags; /* /Flags, see PDF_FONT_* below */
    const pdf_value *font_bbox, *italic_angle, *ascent, *descent, *leading;
    const pdf_value *cap_height, *x_height, *stem_v, *stem_h;
    const pdf_value *avg_width, *max_width, *missing_width;
    const pdf_value *font_file, *font_file2, *font_file3, *char_set;
    const pdf_value *style, *lang, *fd, *cid_set;
} pdf_font_descriptor_view; /* /FontDescriptor, subtype-specific [G17] */
/* Font subtypes Type1, MMType1 (legacy), TrueType, Type3, Type0 composite,
 * CIDFontType0/CIDFontType2 descendants. Glyph strings are character codes
 * interpreted by encoding/CMap, not universally text strings or Unicode.
 * /ToUnicode maps codes to Unicode. /CIDToGIDMap stream: two-byte BE glyph
 * index per CID (or /Identity). /FontFile, /FontFile2, /FontFile3 contain
 * Type1, TrueType, CFF/OpenType etc. Native font formats have independent
 * offsets and checksums; validate using font specifications [S10].
 * Type3 /CharProcs contain content streams, with special d0/d1 operators.
 * Font subset naming (ISO 32000-1, 9.6.4 and applicable composite-font rules):
 * the subset PostScript name has a six-letter uppercase ASCII tag (41..5A),
 * followed by '+' (2B), then the original PostScript font name. Example:
 * /ABCDEF+ExampleFont. For the applicable subset font, /BaseFont and the
 * descriptor /FontName carry the subset name; distinct subsets in one PDF
 * must have distinct tags. Type0 and descendant naming has subtype-specific
 * rules (including possible CMap suffixes); do not impose simple-font rules
 * universally. Preserve the entire decoded name and original name token.
 * A tag is not a fixed binary record or a standardized software identifier.
 */
typedef struct pdf_function_view {
    int64_t function_type; /* /FunctionType 0 sampled, 2 exponential,
                            * 3 stitching, 4 calculator */
    const pdf_value *domain, *range, *size, *bits_per_sample, *order;
    const pdf_value *encode, *decode, *c0, *c1, *n, *functions, *bounds;
} pdf_function_view;
/* Type 0 stream samples packed MSB-first, no byte padding between samples;
 * BitsPerSample 1,2,4,8,12,16,24,32; first input dimension varies fastest.
 * Type 4 stream uses restricted PostScript calculator syntax, braces and
 * stack operations; do not run a general PostScript interpreter on it.
 * Shading types 4..7 mesh streams have bit widths BitsPerCoordinate,
 * BitsPerComponent, BitsPerFlag (where applicable); /Decode maps values.
 * Mesh records are context dependent; see ISO 8.7.4.5, not an ABI struct.
 */
typedef struct pdf_filespec_view {
    const pdf_value *f, *uf, *ef, *rf, *desc, *af_relationship;
    const pdf_value *fs, *dos, *mac, *unix_name, *id, *v, *ci;
    /* /FS /DOS /Mac /Unix /ID /V /CI; legacy platform keys are versioned. */
} pdf_filespec_view;
typedef struct pdf_embedded_file_view {
    pdf_stream_view stream; /* /Type /EmbeddedFile (where specified) */
    const pdf_value *subtype; /* MIME type as escaped PDF name */
    const pdf_value *params; /* /Size decoded bytes, /CheckSum MD5 16 bytes,
                             * /CreationDate /ModDate (where present) */
} pdf_embedded_file_view;
typedef struct pdf_embedded_file_params_view {
    pdf_optional_u64 size; /* /Size uncompressed bytes */
    const pdf_value *checksum; /* /CheckSum 16-byte MD5 of uncompressed data */
    const pdf_value *creation_date, *mod_date, *mac;
} pdf_embedded_file_params_view;
/* /Filespec /EF dictionary maps file keys to embedded-file stream refs;
 * /Names /EmbeddedFiles name tree and /AF can expose attachments; neither
 * alone is guaranteed to enumerate every physical embedded file. Payload
 * is arbitrary bytes, may itself be a PDF, archive, media or executable.
 * /F, /UF are filenames, not trustworthy paths. /CheckSum is not proof
 * of authenticity. Never auto-extract to unsanitized names or open files.
 * /Metadata commonly /Type /Metadata /Subtype /XML, XMP packet; parse
 * XML separately with external entities/network disabled. Name trees
 * /Names pairs key,value sorted by string-byte ordering, /Kids and /Limits;
 * number trees /Nums integer,value pairs with analogous structure.
 * Structure tree /StructTreeRoot, /K, /ParentTree, /RoleMap, /ClassMap
 * carries logical tagging; optional content /OCG, /OCMD, /OCProperties
 * carries visibility state; neither necessarily equals displayed text.
 */

/* ===== 10. INTERACTIVE FLAGS AND SECURITY-SENSITIVE OBJECTS [G14,G16,G18] ========= */
typedef struct pdf_annotation_view {
    const pdf_value *subtype, *rect, *contents, *p, *ap, *as, *a, *aa;
    const pdf_value *fs, *oc;
    const pdf_value *nm, *m, *border, *c, *struct_parent, *af;
    /* /NM unique annotation name on page; /M modification date;
     * /Border array; /C color array; /StructParent structure key. */
    uint32_t flags; /* /F (ASCII integer) */
} pdf_annotation_view;
#define PDF_ANNOT_INVISIBLE     PDF_BIT(1)
#define PDF_ANNOT_HIDDEN        PDF_BIT(2)
#define PDF_ANNOT_PRINT         PDF_BIT(3)
#define PDF_ANNOT_NO_ZOOM       PDF_BIT(4)
#define PDF_ANNOT_NO_ROTATE     PDF_BIT(5)
#define PDF_ANNOT_NO_VIEW       PDF_BIT(6)
#define PDF_ANNOT_READ_ONLY     PDF_BIT(7)
#define PDF_ANNOT_LOCKED        PDF_BIT(8)
#define PDF_ANNOT_TOGGLE_NOVIEW PDF_BIT(9)
#define PDF_ANNOT_LOCKED_CONTENTS PDF_BIT(10)
/* Other /F bits reserved in core annotation table; default 0. Annotation
 * visibility and appearance flags are not access-control guarantees. */
typedef struct pdf_field_view {
    const pdf_value *ft, *parent, *kids, *t, *tu, *tm, *v, *dv, *aa;
    uint32_t flags; /* /Ff; interpretation depends on /FT */
    const pdf_value *opt, *max_len, *da, *q, *ds, *rv, *ti, *i;
    const pdf_value *lock, *sv; /* signature field /Lock and /SV */
} pdf_field_view;
typedef struct pdf_acroform_view {
    const pdf_value *fields; /* /Fields root field array */
    const pdf_value *need_appearances; /* /NeedAppearances, deprecated in 2.0 */
    uint32_t sig_flags; /* /SigFlags default 0 */
    const pdf_value *co, *dr, *da, *q, *xfa;
    /* /CO calculation order, /DR default resources, /DA default appearance,
     * /Q justification 0/1/2, /XFA legacy stream or packet array. [G16,G18] */
} pdf_acroform_view;
#define PDF_SIGFLAGS_SIGNATURES_EXIST PDF_BIT(1)
#define PDF_SIGFLAGS_APPEND_ONLY       PDF_BIT(2)
#define PDF_FIELD_READ_ONLY      PDF_BIT(1)
#define PDF_FIELD_REQUIRED       PDF_BIT(2)
#define PDF_FIELD_NO_EXPORT      PDF_BIT(3)
/* Text field /FT /Tx */
#define PDF_TX_MULTILINE         PDF_BIT(13)
#define PDF_TX_PASSWORD          PDF_BIT(14)
#define PDF_TX_FILE_SELECT       PDF_BIT(21)
#define PDF_TX_DO_NOT_SPELL      PDF_BIT(23)
#define PDF_TX_DO_NOT_SCROLL     PDF_BIT(24)
#define PDF_TX_COMB              PDF_BIT(25)
#define PDF_TX_RICH_TEXT         PDF_BIT(26)
/* Button /FT /Btn */
#define PDF_BTN_NO_TOGGLE_OFF    PDF_BIT(15)
#define PDF_BTN_RADIO            PDF_BIT(16)
#define PDF_BTN_PUSHBUTTON       PDF_BIT(17)
#define PDF_BTN_RADIOS_IN_UNISON PDF_BIT(26)
/* Choice /FT /Ch */
#define PDF_CH_COMBO             PDF_BIT(18)
#define PDF_CH_EDIT              PDF_BIT(19)
#define PDF_CH_SORT              PDF_BIT(20)
#define PDF_CH_MULTISELECT       PDF_BIT(22)
#define PDF_CH_DO_NOT_SPELL      PDF_BIT(23)
#define PDF_CH_COMMIT_ON_CHANGE  PDF_BIT(27)
/* Field /Ff inherits according to field tree rules. Undefined bits reserved;
 * flags are subtype-specific, e.g. bit 26 has two distinct meanings. */
/* Font descriptor /Flags */
#define PDF_FONT_FIXED_PITCH     PDF_BIT(1)
#define PDF_FONT_SERIF           PDF_BIT(2)
#define PDF_FONT_SYMBOLIC        PDF_BIT(3)
#define PDF_FONT_SCRIPT          PDF_BIT(4)
#define PDF_FONT_NONSYMBOLIC     PDF_BIT(6)
#define PDF_FONT_ITALIC          PDF_BIT(7)
#define PDF_FONT_ALL_CAP         PDF_BIT(17)
#define PDF_FONT_SMALL_CAP       PDF_BIT(18)
#define PDF_FONT_FORCE_BOLD      PDF_BIT(19)
/* Other font flag bits reserved; Symbolic/Nonsymbolic mutually exclusive. */
typedef struct pdf_action_view {
    const pdf_value *s;    /* /S action subtype name */
    const pdf_value *next; /* /Next dictionary or array of actions */
    const pdf_value *parameters; /* complete dictionary; subtype-specific */
} pdf_action_view;
/* Passive analysis only. Inspect /OpenAction, /AA, /A, /Next, name trees,
 * annotation and field actions, embedded files, external file specs,
 * /JavaScript (/JS string/stream), /Launch, /URI, /GoToR, /GoToE,
 * /SubmitForm, /ImportData, /Rendition, /RichMedia, XFA legacy XML and
 * other active features. A name alone is not proof of maliciousness; inspect
 * context, reachability, historical objects and declared PDF version.
 * Do not execute actions/scripts, follow URLs, or launch embedded content
 * during format analysis. See NDSS dangerous paths research [S20].
 */

/* ===== 11. SAFE HEX EDITING AND PARSER INVARIANTS [S19-S24] ===========
 * 1. Preserve a byte-for-byte original and hash; work on a copy. Open in
 *    binary mode. Do not normalize newlines or remove trailing bytes.
 * 2. Classify raw spans as lexical syntax, comment, stream payload,
 *    xref record, structural tail or unknown. Maintain a separate decoded
 *    buffer and source association for transformed data. Mapping decoded
 *    bytes to individual stored bits may not exist (compression/crypto).
 * 3. A same-size edit preserves downstream positions but may invalidate
 *    semantics, checksums, compression, authentication and signatures.
 *    A size-changing edit requires recalculating affected /Length, physical
 *    xref offsets, startxref, /Prev, /XRefStm, object stream /First/member
 *    offsets, relevant linearization hints and file size. Xref-stream
 *    record widths may need revision. Embedded format metadata may change.
 *    Do not claim signatures remain valid after a signed-byte edit.
 * 4. Resolve document version and xref chain; compare parsed object ID
 *    with referenced ID. Reject/flag duplicate keys after name decoding,
 *    conflicting object offsets, impossible lengths, conflicting overlaps,
 *    integer overflow, invalid tokens, out-of-range references and cycles.
 *    Parent-child containment and aliases of the same bytes are expected;
 *    compare intervals only within the same buffer and count their union.
 *    Legitimate object graphs contain parent links and cycles: distinguish
 *    prohibited dependency cycles from harmless graph backreferences.
 * 5. Implement checked arithmetic (offset <= limit, len <= limit-offset),
 *    cap recursion, token length, object count, xref entries, revisions,
 *    decoded bytes, filter chain length, image pixels, and total CPU/memory.
 *    Limits are local safety policy, not normative PDF maxima. Report
 *    unsupported encodings separately from malformed input.
 * 6. Treat file bytes as untrusted, including /Size, /Length, /N, /First,
 *    /W, /Index, image geometry, names and external resource locations.
 *    Verify decoder consumption/termination, not just decoded output.
 * 7. Keep strict validation separate from best-effort recovery. Record
 *    each repair and ambiguity. Never silently mix parser interpretations.
 *    Differential analysis with independent engines can expose discrepancies
 *    but agreement is not proof of validity. PDF/A, PDF/X, PDF/UA etc. add
 *    profile constraints, not a new universal physical PDF layout.
 * 8. Compare signed revision with effective revision, and record all
 *    orphaned/unreferenced data without assuming its purpose. Keep active
 *    processing, network, file writes and rendering outside the lexer.
 */
static inline int pdf_span_within(pdf_span s, uint64_t limit) {
    return s.offset <= limit && s.length <= limit - s.offset;
}

/* ===== 12. MINIMAL WORKED PHYSICAL EXAMPLE (generated, LF only) ===== */
/* Every line below represents its literal ASCII bytes plus LF (0A).
 * The final space in each xref record is shown as <SP>, NOT literal text.
 * 0000 (0x0000): %PDF-1.4
 * 0009 (0x0009): 1 0 obj
 * 0017 (0x0011): << /Type /Catalog /Pages 2 0 R >>
 * 0051 (0x0033): endobj
 * 0058 (0x003A): 2 0 obj
 * 0066 (0x0042): << /Type /Pages /Kids [3 0 R] /Count 1 >>
 * 0108 (0x006C): endobj
 * 0115 (0x0073): 3 0 obj
 * 0123 (0x007B): << /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources <<>> /Contents 4 0 R >>
 * 0211 (0x00D3): endobj
 * 0218 (0x00DA): 4 0 obj
 * 0226 (0x00E2): << /Length 4 >>
 * 0242 (0x00F2): stream
 * 0249 (0x00F9): q
 * 0251 (0x00FB): Q
 * 0253 (0x00FD): endstream
 * 0263 (0x0107): endobj
 * 0270 (0x010E): xref
 * 0275 (0x0113): 0 5
 * 0279 (0x0117): 0000000000 65535 f<SP>
 * 0299 (0x012B): 0000000009 00000 n<SP>
 * 0319 (0x013F): 0000000058 00000 n<SP>
 * 0339 (0x0153): 0000000115 00000 n<SP>
 * 0359 (0x0167): 0000000218 00000 n<SP>
 * 0379 (0x017B): trailer
 * 0387 (0x0183): << /Size 5 /Root 1 0 R >>
 * 0413 (0x019D): startxref
 * 0423 (0x01A7): 270
 * 0427 (0x01AB): %%EOF
 * File size = 433 bytes; startxref = 270; object offsets = [9, 58, 115, 218].
 * /Length=4 counts 71 0A 51 0A; the payload ends in LF. A separate
 * separator EOL is recommended by ISO but is not part of the payload.
 * The example contains a blank page; q/Q save and restore graphics state.
 */

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(pdf_wire_zlib_header) == 2, "zlib header");
static_assert(sizeof(pdf_wire_zlib_adler32) == 4, "zlib checksum");
static_assert(sizeof(pdf_wire_deflate_stored_lengths) == 4, "stored lengths");
static_assert(sizeof(pdf_wire_jpeg_segment_prefix) == 4, "JPEG prefix");
static_assert(sizeof(pdf_wire_jp2_box_prefix) == 8, "JP2 prefix");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(pdf_wire_zlib_header) == 2, "zlib header");
_Static_assert(sizeof(pdf_wire_zlib_adler32) == 4, "zlib checksum");
_Static_assert(sizeof(pdf_wire_deflate_stored_lengths) == 4, "stored lengths");
_Static_assert(sizeof(pdf_wire_jpeg_segment_prefix) == 4, "JPEG prefix");
_Static_assert(sizeof(pdf_wire_jp2_box_prefix) == 8, "JP2 prefix");
#endif

/* ===== SOURCE REGISTER / FURTHER NORMATIVE DEPENDENCIES =============
 * Revision 4 rechecked the resolved errata in clauses 7 and 14; other
 * references below are inherited from Revision 3, not newly audited.
 * Research dates: 2026-12-11 and 2026-12-12. URLs below identify sources used for this
 * structural synthesis and clearly indicated further normative references.
 * ISO 32000-2 complete sponsored edition is linked but was not obtained
 * in full in this research session; current errata, the 1.7 reference,
 * implementation notes and schema resources were consulted instead.
 * The document is not an exhaustive transcription of any standard.
 *
 * S01 ISO 32000-1:2008 / Adobe published reference (clauses 7-14, Annex F).
 * https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf
 * Accessible copy consulted: https://pdf-lib.js.org/assets/with_large_page_count.pdf
 * S02 ISO 32000-2:2020 official catalog entry and sponsored edition.
 * https://www.iso.org/standard/75839.html
 * https://pdfa.org/resource/iso-32000-2/
 * https://pdfa.org/sponsored-standards/
 * S03 PDF 2.0 resolved errata; syntax and other clauses.
 * https://pdf-issues.pdfa.org/32000-2-2020/
 * https://pdf-issues.pdfa.org/32000-2-2020/clause07.html
 * https://pdf-issues.pdfa.org/32000-2-2020/clause14.html
 * https://github.com/pdf-association/pdf-issues
 * S04 Historical PDF references, addenda and ISO standards index.
 * https://pdfa.org/resource/pdf-specification-archive/
 * https://pdfa.org/pdf-standards/
 * S05 Arlington PDF Model (complete formal DOM schema resource; consult
 * applicable version, predicates and coverage limitations in model notes).
 * https://pdfa.org/resource/arlington-pdf-model/
 * https://github.com/pdf-association/arlington-pdf-model
 * https://github.com/pdf-association/arlington-pdf-model/blob/master/MODEL_NOTES.md
 * S06 Arlington / SafeDocs research and validation tooling.
 * https://safedocs.pdfa.org/
 * https://pdfa.org/safedocs-latest-research-into-securing-pdf/
 * https://pdfa.verapdf.org/tools/verapdf-arlington/
 * S07 Library of Congress format description and IETF media-type registration.
 * https://www.loc.gov/preservation/digital/formats/fdd/fdd000030
 * https://www.rfc-editor.org/rfc/rfc8118.html
 * S08 qpdf object streams, xref streams and hybrid index implementation.
 * https://github.com/qpdf/qpdf/blob/main/manual/object-streams.rst
 * https://qpdf.readthedocs.io/en/stable/cli.html
 * S09 PDF Association, parsing dialects and COS syntax inspection.
 * https://pdfa.org/parsing-pdfs-dialects/
 * https://github.com/pdf-association/pdf-cos-syntax/
 * S10 Normative references directory (codec, font, ICC, XML and media specs;
 * follow individual documents for complete bitstream grammars).
 * https://pdfa.org/iso-32000-normative-references/
 * S11 RFC 1950 ZLIB and RFC 1951 DEFLATE.
 * https://www.rfc-editor.org/info/rfc1950/
 * https://www.rfc-editor.org/rfc/rfc1951.html
 * S12 W3C PNG specification, filtering and sample packing.
 * https://www.w3.org/TR/png/
 * S13 External codec standards (further normative references via S10):
 * ITU-T T.4/T.6 facsimile, T.81 JPEG, T.88 JBIG2, T.800 JPEG 2000;
 * TIFF 6.0, ISO 10918-1, ISO 14492, ISO 15444-1, font and ICC standards.
 * S14 qpdf encryption and permissions implementation notes.
 * https://github.com/qpdf/qpdf/blob/main/manual/encryption.rst
 * S15 ISO/TS 32003 AES-GCM extension.
 * https://www.iso.org/standard/45876.html
 * https://pdfa.org/resource/iso-ts-32003-aes-gcm/
 * S16 ISO/TS 32004 MAC/integrity extension.
 * https://pdfa.org/resource/iso-ts-32004-integrity-protection/
 * S17 PDF 2.0 extensions register (32001 hashes, 32002 signatures, etc.).
 * https://pdfa.org/extensions/
 * S18 Linearization errata and qpdf implementation notes.
 * https://pdf-issues.pdfa.org/32000-2-2020/clauseAnnexF.html
 * https://qpdf.readthedocs.io/en/stable/linearization.html
 * S19 PDF Association, Challenges in the forensic analysis of PDF files.
 * https://pdfa.org/challenges-in-the-forensic-analysis-of-pdf-files/
 * S20 Mueller et al., Processing Dangerous Paths -- On Security and
 * Privacy of the Portable Document Format (NDSS 2021).
 * https://www.ndss-symposium.org/ndss-paper/processing-dangerous-paths-on-security-and-privacy-of-the-portable-document-format/
 * S21 Endignoux, Levillain, Migeon, Caradoc: a pragmatic approach to PDF
 * parsing and validation (2016).
 * https://gendignoux.com/assets/pdf/2016-05-caradoc-endignoux.pdf
 * S22 The Pitfalls of Protocol Design: Attempting to Write a Formally
 * Verified PDF Parser (2014), recursive parsing and termination.
 * https://www.ieee-security.org/TC/SPW2014/papers/5103a198.PDF
 * S23 Shadow Attacks: Hiding and Replacing Content in Signed PDFs (2021).
 * https://casa.rub.de/en/research/publications/detail/shadow-attacks-hiding-and-replacing-content-in-signed-pdfs
 * https://pdf-insecurity.org/signature/isa.html
 * S24 Additional forensic/format research.
 * https://pdfa.org/pdf-malformations-and-more/
 * https://pdfa.org/pdf-research-portal/
 * https://pubmed.ncbi.nlm.nih.gov/41243949/
  *
 * ===== REVISION 2: GITHUB IMPLEMENTATION REVIEW (2026-12-11) ========
 * Branch URLs are mutable, not pinned commits. Selected source sections
 * and parser definitions were examined online; no repository build or
 * exhaustive per-field conformance test was performed. Implementation
 * evidence supports groups of fields, not every optional schema entry.
 * View-only fields (spans, origins, pointers, counts) are local modeling
 * decisions, not on-disk fields or a claim of matching any parser ABI.
 * Original external codec, ASN.1 and extension bitstream details remain
 * dependent on their respective normative specs (S10-S17). GCM/MAC
 * extension details were not independently validated by this parser pass.
 *
 * G01 MuPDF lexer and indirect-object parsing (lex_number, pdf_parse_ind_obj).
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-lex.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-parse.c
 * G02 qpdf object model and content operations.
 * https://github.com/qpdf/qpdf/blob/main/libqpdf/QPDFObjectHandle.cc
 * https://github.com/py-pdf/pypdf/blob/main/pypdf/generic/_data_structures.py
 * G03 PDFium syntax parser (ReadStream, FindStreamEndPos, GetIndirectObject).
 * https://github.com/chromium/pdfium/blob/main/core/fpdfapi/parser/cpdf_syntax_parser.cpp
 * G04 MuPDF xref, physical offsets, stream offsets, recovery.
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-xref.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-repair.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/include/mupdf/pdf/xref.h
 * G05 MuPDF stream filter selection, parameters, length and external data.
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-stream.c
 * G06 pypdf reader (_read_pdf15_xref_stream, _process_xref_stream).
 * https://github.com/py-pdf/pypdf/blob/main/pypdf/_reader.py
 * G07 PDF.js xref parser (readXRefStream, readXRef, fetch).
 * https://github.com/mozilla/pdf.js/blob/master/src/core/xref.js
 * G08 qpdf object/xref streams, restrictions and hybrid precedence.
 * https://github.com/qpdf/qpdf/blob/main/manual/object-streams.rst
 * G09 PDF.js parser: lexer, inline images and filter dispatch.
 * https://github.com/mozilla/pdf.js/blob/master/src/core/parser.js
 * G10 Brotli filter extension (normative complement to G09/G16).
 * https://pdfa.org/resource/extension-brotli/
 * https://www.rfc-editor.org/rfc/rfc7932.html
 * G11 pypdf filter implementations (FlateDecode, predictor, ASCIIHexDecode).
 * https://github.com/py-pdf/pypdf/blob/main/pypdf/filters.py
 * G12 qpdf encryption dictionary and crypt filter parsing.
 * https://github.com/qpdf/qpdf/blob/main/libqpdf/QPDF_encryption.cc
 * G13 MuPDF crypt parser and pypdf encryption.
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-crypt.c
 * https://github.com/py-pdf/pypdf/blob/main/pypdf/_encryption.py
 * G14 MuPDF signature and write code.
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-signature.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-write.c
 * G15 qpdf linearization (readHPageOffset, readHSharedObject, readHGeneric).
 * https://github.com/qpdf/qpdf/blob/main/libqpdf/QPDF_linearization.cc
 * https://github.com/qpdf/qpdf/blob/main/manual/linearization.rst
 * G16 pypdf DOM keys, filter names, and flag constants; MuPDF page tree.
 * https://github.com/py-pdf/pypdf/blob/main/pypdf/constants.py
 * https://github.com/py-pdf/pypdf/blob/main/pypdf/_page.py
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-page.c
 * G17 MuPDF images, fonts, functions and name registry.
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-image.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-font.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-type3.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-function.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/include/mupdf/pdf/name-table.h
 * G18 MuPDF interactive form, annotation and optional content code.
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-form.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-annot.c
 * https://github.com/ArtifexSoftware/mupdf/blob/master/source/pdf/pdf-layer.c
 * G19 Apache PDFBox COS parser (additional design corroboration).
 * https://github.com/apache/pdfbox/blob/trunk/pdfbox/src/main/java/org/apache/pdfbox/pdfparser/COSParser.java
 * G20 pypdf parsing documentation (object cache and decoding design).
 * https://github.com/py-pdf/pypdf/blob/main/docs/dev/pypdf-parsing.md
 *
 * ===== REVISION 3: METADATA AND RESOURCE COVERAGE (2026-12-12) ======
 * Retains all prior WIRE and VIEW layouts; adds three optional typed views
 * and documentation. ISO 32000-1 clauses 7.8.3, 9.6.4 and 14.3 (S01),
 * PDF 2.0 metadata guidance and Adobe XMP namespace documentation provide
 * the semantic basis. This is a targeted update, not a full standards audit.
 * M01 PDF Association, PDF 2.0 metadata migration guidance.
 * https://pdfa.org/how-to-get-started-with-pdf-2-0/
 * M02 Library of Congress, PDF 2.0 format description (Info deprecation).
 * https://www.loc.gov/preservation/digital/formats/fdd/fdd000474.shtml
 * M03 Adobe XMP PDF namespace (PDF-specific properties).
 * https://developer.adobe.com/xmp/docs/xmp-namespaces/pdf/
 * M04 Adobe XMP Basic namespace (tool and date properties).
 * https://github.com/adobe/xmp-docs/blob/master/XMPNamespaces/xmp.md
 * M05 Adobe XMP Dublin Core namespace (descriptive metadata).
 * https://developer.adobe.com/xmp/docs/xmp-namespaces/dc/
 * M06 Adobe XMP Media Management namespace (identifiers and history).
 * https://developer.adobe.com/xmp/docs/xmp-namespaces/xmp-mm/
 */

#endif /* PDF_DICTIONARY_H_INCLUDED */

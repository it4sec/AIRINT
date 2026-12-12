#ifndef PDF_FILE_FORMAT_H_INCLUDED
#define PDF_FILE_FORMAT_H_INCLUDED

/* PDF FILE FORMAT — Revision 4, 2026-12-12
 * Structural reference derived from Revision 3 (ISO 32000-1 and -2).
 * This header describes byte layout and generic syntactic boundaries only.
 * Named object schemas, interpreted values, flags, codecs, analysis states,
 * reader-specific behavior, and forensic guidance are in dictionary.h.
 * No software fingerprints or sample document metadata are defined here.
 *
 * WIRE types describe consecutive octets in the stated address space.
 * LAYOUT types are non-owning host-side descriptions of variable-length
 * syntax, not serialized C structs. Never cast file bytes to a LAYOUT.
 * PDF has no universal fixed-length file header, byte order or checksum.
 * All offsets are zero-based; lengths count octets, not characters.
 * Each span belongs to the buffer specified by its containing layout.
 * A decoded buffer is not the original file. Never mix their offsets.
 * A parent span may contain its children; aliases do not add file bytes.
 * Optional spans distinguish absent syntax from present zero-length data.
 * A valid layout does not imply semantic validity of any dictionary value.
 */
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#if CHAR_BIT != 8
#error "PDF wire layout requires 8-bit bytes"
#endif

#define PDF_FILE_FORMAT_REVISION 4u /* reference revision, not PDF version */
#define PDF_MAGIC_BYTES          "\x25\x50\x44\x46\x2D" /* %PDF- */
#define PDF_MAGIC_SIZE           5u
#define PDF_HEADER_TOKEN_SIZE    8u
#define PDF_EOF_BYTES            "\x25\x25\x45\x4F\x46" /* %%EOF */
#define PDF_EOF_SIZE             5u
#define PDF_XREF_RECORD_SIZE     20u

/* 1. Fixed PDF syntax records. [ISO 32000-1/-2, clauses 7.5, Annex F] */
typedef struct pdf_wire_header_token {
    uint8_t magic[5];       /* 0..4: 25 50 44 46 2D = %PDF- */
    uint8_t major_ascii;    /* 5: 31 ('1') or 32 ('2') */
    uint8_t dot;            /* 6: 2E */
    uint8_t minor_ascii;    /* 7: 30..37 for 1.x; 30 for 2.0 */
} pdf_wire_header_token;

typedef struct pdf_wire_eof_token {
    uint8_t bytes[5];       /* 25 25 45 4F 46; line marker, not a NUL string */
} pdf_wire_eof_token;

typedef struct pdf_wire_xref_record {
    uint8_t offset_or_next_free_ascii[10]; /* 0..9: digits 30..39 */
    uint8_t space1;                       /* 10: 20 */
    uint8_t generation_ascii[5];          /* 11..15: digits 30..39 */
    uint8_t space2;                       /* 16: 20 */
    uint8_t status;                       /* 17: 6E 'n' or 66 'f' */
    uint8_t terminator[2];                /* 18..19: 0D 0A, 20 0A, 20 0D */
} pdf_wire_xref_record;

/* Header token is followed by an EOL, outside the eight-octet record.
 * Binary PDFs have a following comment with at least four high-bit octets;
 * its byte values are not fixed. No software-specific marker is required.
 * Classic xref rows are exactly 20 octets; subsection headers are variable.
 * Other structural tokens and EOL sequences are described below.
 */

/* 2. Variable-length structural syntax (original file buffer unless noted). */
typedef struct pdf_span {
    uint64_t offset;
    uint64_t length;
} pdf_span;
typedef struct pdf_optional_span {
    int present;
    pdf_span span;
} pdf_optional_span;

typedef struct pdf_header_layout {
    pdf_span token;
    pdf_span eol;
    pdf_optional_span binary_comment; /* entire comment line, including %; EOL separate */
    pdf_optional_span binary_comment_eol;
} pdf_header_layout;

/* General syntax is a case-sensitive byte language. EOL = LF, CR or CRLF.
 * PDF whitespace: NUL, HT, LF, FF, CR, SP. Comments start with % and end
 * at EOL or EOF in ordinary lexical context, not inside opaque payloads.
 * Values use the following variable-length grammar (schematic):
 *   boolean | null | integer | real | name | literal-string | hex-string
 *   | array | dictionary | indirect-reference
 *   name             = '/' followed by name bytes (optional #HH escapes)
 *   literal-string   = '(' balanced/escaped bytes ')'
 *   hex-string       = '<' hex digits and permitted whitespace '>'
 *   array            = '[' value* ']'
 *   dictionary       = '<<' (name value)* '>>'
 *   indirect-reference = decimal WS decimal WS 'R'
 * Numbers are ASCII tokens, not native-endian integers; value semantics,
 * encodings, allowed names and decoding rules are in dictionary.h.
 * Delimiters may supply token boundaries without whitespace. Stream data
 * is opaque until its extent is determined from the applicable grammar.
 */
typedef struct pdf_indirect_object_layout {
    pdf_span whole; /* includes first object-number digit through endobj */
    pdf_span number_token;
    pdf_span generation_token;
    pdf_span obj_keyword;
    pdf_span value_bytes;
    pdf_span endobj_keyword;
} pdf_indirect_object_layout;
/* decimal WS decimal WS obj WS value WS endobj */

typedef struct pdf_stream_layout {
    pdf_span dictionary;
    pdf_span stream_keyword;
    pdf_span opening_eol;
    pdf_span raw_data;
    pdf_optional_span separator_eol;
    pdf_span endstream_keyword;
} pdf_stream_layout;
/* A stream is an indirect object whose value consists of a dictionary,
 * the stream keyword, LF or CRLF, the encoded bytes, an optional separator
 * EOL and endstream. The encoded extent is governed by its dictionary.
 * Stream payloads can contain any octet, including apparent PDF keywords.
 */

typedef struct pdf_xref_subsection_layout {
    pdf_span header; /* ASCII first-object number and row count */
    pdf_span records; /* sequence of 20-octet records */
} pdf_xref_subsection_layout;
typedef struct pdf_xref_table_layout {
    pdf_span xref_keyword;
    const pdf_xref_subsection_layout *subsections;
    size_t subsection_count;
} pdf_xref_table_layout;
/* Classic xref: xref EOL, then one or more subsection headers and rows.
 * Cross-reference streams use variable-width unsigned big-endian fields
 * in a decoded payload, with field widths declared by the stream dictionary.
 * A hybrid layout contains both forms. Their semantic mapping is separate.
 */
typedef struct pdf_trailer_layout {
    pdf_span trailer_keyword;
    pdf_span dictionary;
} pdf_trailer_layout;
typedef struct pdf_revision_tail_layout {
    pdf_span startxref_keyword;
    pdf_span offset_token; /* variable-width ASCII decimal */
    pdf_span eof_marker;
    pdf_optional_span final_eol;
} pdf_revision_tail_layout;
/* Classic trailer: trailer EOL dictionary EOL startxref EOL offset EOL %%EOF.
 * Stream-based xref: its stream dictionary also serves as the trailer;
 * no separate trailer keyword is required. The tail remains startxref/EOF.
 */

typedef struct pdf_objstm_member_layout {
    pdf_span number_token;
    pdf_span offset_token;
    pdf_span decoded_value;
} pdf_objstm_member_layout;
/* Object streams (decoded buffer): ASCII object-number/offset token pairs,
 * then member values. Member values have no obj/endobj wrappers.
 * The dictionary specifies the member count and start of the value area.
 */
typedef struct pdf_content_operation_layout {
    pdf_span operator_token; /* in a decoded content buffer */
} pdf_content_operation_layout;
typedef struct pdf_inline_image_layout {
    pdf_span bi;
    pdf_span dictionary_tokens;
    pdf_span id;
    pdf_span raw_image_bytes;
    pdf_span ei;
    pdf_optional_span id_separator;
} pdf_inline_image_layout;
/* In decoded content: operands precede an operator. Inline images use
 * BI key/value pairs ID data EI; no << >> wrapper around those pairs.
 * The image extent and operator semantics depend on the dictionary.
 */

/* Physical file arrangements (not fixed concatenation lengths):
 *   header | indirect objects | xref | trailer | startxref | EOF
 *   header | indirect objects | xref stream | startxref | EOF
 *   hybrid: classic xref and supplementary xref stream
 *   incremental: previous bytes followed by new/changed objects and index
 *   linearized: first-page and main xref sections plus hint streams
 * Multiple xref sections do not necessarily mean multiple revisions.
 * Observed nonconforming variants may include a prefix, trailing bytes,
 * alternate stream opening separators or malformed length declarations.
 * Such bytes are not part of the conforming grammar; preserve their spans
 * separately if describing them. No recovery policy is specified here.
 */
typedef struct pdf_file_layout {
    uint64_t file_length;
    pdf_header_layout header;
    pdf_optional_span preamble;
    pdf_optional_span trailing_data;
} pdf_file_layout;

/* 3. PDF-specific decoded payload layouts, not file offsets.
 * Security-handler fields below describe decoded strings or decrypted
 * blocks; they are not visible as those bytes in encrypted file syntax.
 * Selection of a security handler and interpretation of values are in
 * dictionary.h. */
typedef struct pdf_wire_r5_r6_password_entry {
    uint8_t hash[32], validation_salt[8], key_salt[8]; /* decoded O or U */
} pdf_wire_r5_r6_password_entry;

typedef struct pdf_wire_aes_cbc_iv { uint8_t iv[16]; } pdf_wire_aes_cbc_iv;

typedef struct pdf_wire_aes_gcm_iv { uint8_t iv[12]; } pdf_wire_aes_gcm_iv;

typedef struct pdf_wire_aes_gcm_tag { uint8_t tag[16]; } pdf_wire_aes_gcm_tag;

typedef struct pdf_wire_decrypted_perms {
    uint8_t p_le[4]; uint8_t reserved_ff[4]; uint8_t metadata;
    uint8_t marker_adb[3]; uint8_t random[4];
} pdf_wire_decrypted_perms; /* NOT ciphertext on disk */

typedef struct pdf_wire_page_hint_header {
    uint8_t least_objects_be[4];       /* 0..3 */
    uint8_t first_page_location_be[4]; /* 4..7 */
    uint8_t object_count_delta_bits_be[2]; /* 8..9 */
    uint8_t least_page_length_be[4];   /* 10..13 */
    uint8_t page_length_delta_bits_be[2]; /* 14..15 */
    uint8_t least_content_offset_be[4]; /* 16..19 */
    uint8_t content_offset_delta_bits_be[2]; /* 20..21 */
    uint8_t least_content_length_be[4]; /* 22..25 */
    uint8_t content_length_delta_bits_be[2]; /* 26..27 */
    uint8_t shared_count_bits_be[2];   /* 28..29 */
    uint8_t shared_id_bits_be[2];      /* 30..31 */
    uint8_t shared_numerator_bits_be[2]; /* 32..33 */
    uint8_t shared_denominator_be[2];  /* 34..35 */
} pdf_wire_page_hint_header; /* decoded, 36 octets, Annex F Table F.3 */

typedef struct pdf_wire_shared_hint_header {
    uint8_t first_shared_object_be[4]; /* 0..3 */
    uint8_t first_shared_location_be[4]; /* 4..7 */
    uint8_t first_page_group_count_be[4]; /* 8..11 */
    uint8_t total_group_count_be[4];   /* 12..15 */
    uint8_t group_object_count_bits_be[2]; /* 16..17 */
    uint8_t least_group_length_be[4];  /* 18..21 */
    uint8_t group_length_delta_bits_be[2]; /* 22..23 */
} pdf_wire_shared_hint_header; /* decoded, 24 octets, Table F.5 */

typedef struct pdf_wire_generic_hint_header {
    uint8_t first_object_be[4], first_object_offset_be[4];
    uint8_t object_count_be[4], group_length_be[4];
} pdf_wire_generic_hint_header; /* decoded 16 octets, generic hints [G15] */

/* Annex F hint data after the fixed headers is MSB-first bit-packed;
 * each group's field widths come from the applicable header. Field groups
 * are rounded to byte boundaries as specified in Annex F. Hint stream
 * locations and dictionary values are interpreted in dictionary.h.
 */

/* Compile-time checks for the fixed layouts only. */
#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(pdf_wire_header_token) == 8, "header token size");
static_assert(sizeof(pdf_wire_eof_token) == 5, "EOF token size");
static_assert(sizeof(pdf_wire_xref_record) == 20, "xref size");
static_assert(offsetof(pdf_wire_xref_record, status) == 17, "xref status offset");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(pdf_wire_header_token) == 8, "header token size");
_Static_assert(sizeof(pdf_wire_eof_token) == 5, "EOF token size");
_Static_assert(sizeof(pdf_wire_xref_record) == 20, "xref size");
_Static_assert(offsetof(pdf_wire_xref_record, status) == 17, "xref status offset");
#endif

#if defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(pdf_wire_page_hint_header) == 36, "page hint header");
static_assert(sizeof(pdf_wire_shared_hint_header) == 24, "shared hint header");
static_assert(sizeof(pdf_wire_decrypted_perms) == 16, "Perms block");
static_assert(sizeof(pdf_wire_generic_hint_header) == 16, "generic hint");
static_assert(sizeof(pdf_wire_r5_r6_password_entry) == 48, "R5/R6 O/U");
static_assert(sizeof(pdf_wire_aes_cbc_iv) == 16, "CBC IV");
static_assert(sizeof(pdf_wire_aes_gcm_iv) == 12, "GCM IV");
static_assert(sizeof(pdf_wire_aes_gcm_tag) == 16, "GCM tag");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(pdf_wire_page_hint_header) == 36, "page hint header");
_Static_assert(sizeof(pdf_wire_shared_hint_header) == 24, "shared hint header");
_Static_assert(sizeof(pdf_wire_decrypted_perms) == 16, "Perms block");
_Static_assert(sizeof(pdf_wire_generic_hint_header) == 16, "generic hint");
_Static_assert(sizeof(pdf_wire_r5_r6_password_entry) == 48, "R5/R6 O/U");
_Static_assert(sizeof(pdf_wire_aes_cbc_iv) == 16, "CBC IV");
_Static_assert(sizeof(pdf_wire_aes_gcm_iv) == 12, "GCM IV");
_Static_assert(sizeof(pdf_wire_aes_gcm_tag) == 16, "GCM tag");
#endif

/* Normative reference: ISO 32000-1:2008 and ISO 32000-2:2020, including
 * published errata: https://pdf-issues.pdfa.org/32000-2-2020/
 * Full inherited source register is maintained in dictionary.h.
 */
#endif /* PDF_FILE_FORMAT_H_INCLUDED */

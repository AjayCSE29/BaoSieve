#include "baosieve_proto.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct record_list {
    baosieve_audit_record *items;
    size_t count;
    size_t capacity;
} record_list;

static int append_record(record_list *list, uint32_t word0, uint32_t word1)
{
    baosieve_audit_record *grown;
    size_t capacity;

    if (list->count == list->capacity) {
        capacity = (list->capacity == 0u) ? 16u : list->capacity * 2u;
        grown = (baosieve_audit_record *)realloc(
            list->items, capacity * sizeof(*list->items));
        if (grown == NULL) {
            fprintf(stderr, "error: out of memory\n");
            return 0;
        }
        list->items = grown;
        list->capacity = capacity;
    }
    list->items[list->count++] = baosieve_audit_decode(word0, word1);
    return 1;
}

static int append_word_pair(record_list *list, uint32_t *pending,
                            int *has_pending, uint32_t word)
{
    if (!*has_pending) {
        *pending = word;
        *has_pending = 1;
        return 1;
    }
    *has_pending = 0;
    return append_record(list, *pending, word);
}

static int parse_hex_value(const char *text, const char **end,
                           uint32_t *value)
{
    char *parsed_end;
    unsigned long parsed;

    while (isspace((unsigned char)*text) || *text == ',' || *text == '=') {
        ++text;
    }
    if (*text == '\0' || *text == '-') {
        return 0;
    }
    errno = 0;
    parsed = strtoul(text, &parsed_end, 16);
    if (parsed_end == text || errno == ERANGE || parsed > UINT32_MAX) {
        return 0;
    }
    *value = (uint32_t)parsed;
    *end = parsed_end;
    return 1;
}

static int parse_audit_line(const char *line, record_list *list)
{
    const char *cursor = strstr(line, "audit=");
    const char *end;
    uint32_t word0;
    uint32_t word1;

    if (cursor == NULL) {
        return 0;
    }
    cursor += strlen("audit=");
    if (!parse_hex_value(cursor, &end, &word0) || *end != ',' ||
        !parse_hex_value(end + 1, &cursor, &word1)) {
        return -1;
    }
    return append_record(list, word0, word1) ? 1 : -1;
}

static int parse_fifo_drain_line(const char *line, record_list *list,
                                 uint32_t *pending, int *has_pending)
{
    const char *cursor = strstr(line, "[fifo_drain]");
    const char *equals;
    const char *end;
    uint32_t word;

    if (cursor == NULL) {
        return 0;
    }
    cursor += strlen("[fifo_drain]");
    while (isspace((unsigned char)*cursor)) {
        ++cursor;
    }
    /* Ignore the bank-level header; consume only indexed FIFO words. */
    if (*cursor++ != '[' || !isdigit((unsigned char)*cursor)) {
        return 0;
    }
    while (isdigit((unsigned char)*cursor)) {
        ++cursor;
    }
    if (*cursor++ != ']') {
        return 0;
    }
    equals = strchr(cursor, '=');
    if (equals == NULL || !parse_hex_value(equals + 1, &end, &word)) {
        return -1;
    }
    return append_word_pair(list, pending, has_pending, word) ? 1 : -1;
}

static int append_raw_hex_tokens(const char *text, record_list *list,
                                 uint32_t *pending, int *has_pending)
{
    char *copy = (char *)malloc(strlen(text) + 1u);
    char *token;
    int ok = 1;

    if (copy == NULL) {
        fprintf(stderr, "error: out of memory\n");
        return 0;
    }
    strcpy(copy, text);
    token = strtok(copy, " \t\r\n,;[](){}:=");
    while (token != NULL) {
        const char *digits = token;
        size_t length;
        char *end;
        unsigned long parsed;

        if (digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
            digits += 2;
        }
        length = strlen(digits);
        if (length == 8u) {
            size_t i;
            int all_hex = 1;
            for (i = 0; i < length; ++i) {
                if (!isxdigit((unsigned char)digits[i])) {
                    all_hex = 0;
                    break;
                }
            }
            if (all_hex) {
                errno = 0;
                parsed = strtoul(digits, &end, 16);
                if (errno == 0 && *end == '\0' && parsed <= UINT32_MAX &&
                    !append_word_pair(list, pending, has_pending,
                                      (uint32_t)parsed)) {
                    ok = 0;
                    break;
                }
            }
        }
        token = strtok(NULL, " \t\r\n,;[](){}:=");
    }
    free(copy);
    return ok;
}

static int parse_text(const char *text, record_list *list)
{
    char *copy = (char *)malloc(strlen(text) + 1u);
    char *line;
    uint32_t pending = 0u;
    int has_pending = 0;
    int found_structured = 0;
    int ok = 1;

    if (copy == NULL) {
        fprintf(stderr, "error: out of memory\n");
        return 0;
    }
    strcpy(copy, text);
    line = strtok(copy, "\n");
    while (line != NULL) {
        int result = parse_audit_line(line, list);
        if (result < 0) {
            ok = 0;
            break;
        }
        if (result > 0) {
            found_structured = 1;
        } else {
            result = parse_fifo_drain_line(line, list, &pending,
                                           &has_pending);
            if (result < 0) {
                ok = 0;
                break;
            }
            if (result > 0) {
                found_structured = 1;
            }
        }
        line = strtok(NULL, "\n");
    }
    if (has_pending) {
        fprintf(stderr, "error: unmatched FIFO3 audit word\n");
        ok = 0;
    }
    free(copy);
    if (!ok || found_structured) {
        return ok;
    }
    pending = 0u;
    has_pending = 0;
    return append_raw_hex_tokens(text, list, &pending, &has_pending) &&
           !has_pending;
}

static int read_stream(FILE *stream, char **text)
{
    size_t used = 0u;
    size_t capacity = 4096u;
    char *buffer = (char *)malloc(capacity);

    if (buffer == NULL) {
        return 0;
    }
    for (;;) {
        size_t got;
        if (used + 2048u + 1u > capacity) {
            char *grown;
            capacity *= 2u;
            grown = (char *)realloc(buffer, capacity);
            if (grown == NULL) {
                free(buffer);
                return 0;
            }
            buffer = grown;
        }
        got = fread(buffer + used, 1u, capacity - used - 1u, stream);
        used += got;
        if (got == 0u) {
            if (ferror(stream)) {
                free(buffer);
                return 0;
            }
            break;
        }
    }
    buffer[used] = '\0';
    *text = buffer;
    return 1;
}

static int parse_file(const char *path, record_list *list)
{
    FILE *file;
    char *text;
    int ok;

    file = (strcmp(path, "-") == 0) ? stdin : fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "error: cannot open '%s': %s\n", path,
                strerror(errno));
        return 0;
    }
    if (!read_stream(file, &text)) {
        fprintf(stderr, "error: cannot read '%s'\n", path);
        if (file != stdin) {
            fclose(file);
        }
        return 0;
    }
    if (file != stdin) {
        fclose(file);
    }
    ok = parse_text(text, list);
    free(text);
    if (!ok) {
        fprintf(stderr, "error: malformed or incomplete audit input in '%s'\n",
                path);
    }
    return ok;
}

static int parse_cli_word(const char *text, uint32_t *value)
{
    const char *digits = text;
    char *end;
    unsigned long parsed;

    if (digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
        digits += 2;
    }
    if (*digits == '\0' || *digits == '-') {
        return 0;
    }
    errno = 0;
    parsed = strtoul(digits, &end, 16);
    if (errno == ERANGE || *end != '\0' || end == digits ||
        parsed > UINT32_MAX) {
        return 0;
    }
    *value = (uint32_t)parsed;
    return 1;
}

static const char *reason_name(uint8_t reason)
{
    static const char *const names[] = {
        "NONE", "DENY_EMPTY_FRAME", "DENY_BIT_MISALIGNED",
        "DENY_FRAME_OVERFLOW", "DENY_FORBIDDEN_OPCODE",
        "DENY_UNKNOWN_OPCODE", "DENY_MALFORMED_FRAME", "DENY_ADDR_WRAP",
        "DENY_NO_WREN", "DENY_PROTECTED_REGION", "DENY_BOUNDARY_CROSS",
        "DENY_POLICY_LOCKED"
    };
    if ((size_t)reason >= sizeof(names) / sizeof(names[0])) {
        return "UNKNOWN_REASON";
    }
    return names[reason];
}

static const char *opcode_name(uint8_t opcode)
{
    switch (opcode) {
    case 0x00u: return "NONE";
    case BAOSIEVE_SPI_READ: return "READ";
    case BAOSIEVE_SPI_WREN: return "WREN";
    case BAOSIEVE_SPI_PAGE_PROGRAM: return "PAGE_PROGRAM";
    case BAOSIEVE_SPI_SECTOR_ERASE: return "SECTOR_ERASE";
    case BAOSIEVE_SPI_CHIP_ERASE: return "CHIP_ERASE_C7";
    case BAOSIEVE_SPI_CHIP_ERASE_ALT: return "CHIP_ERASE_60";
    case BAOSIEVE_SPI_WRITE_STATUS: return "WRITE_STATUS_01";
    default: return "UNKNOWN_OPCODE";
    }
}

static void print_records(const record_list *list)
{
    size_t i;
    puts("VERDICT  REASON_NAME             OPCODE_NAME       LEN  SEQ  X31_LOW8  ADDR");
    for (i = 0u; i < list->count; ++i) {
        const baosieve_audit_record *r = &list->items[i];
        printf("%-8s %-23s %-16s %3u  %3u  0x%02X      0x%06X\n",
               r->allowed ? "ALLOW" : "DENY", reason_name(r->reason),
               opcode_name(r->opcode), (unsigned)r->length,
               (unsigned)r->sequence, (unsigned)r->x31_low8,
               (unsigned)r->address);
    }
}

typedef struct golden_record {
    uint32_t word0;
    uint32_t word1;
    uint8_t allowed;
    uint8_t reason;
    uint8_t opcode;
    uint8_t length;
    uint8_t sequence;
    uint8_t x31_low8;
    uint32_t address;
} golden_record;

static const golden_record physical_golden[] = {
    {0x0b000000u, 0xd1000000u, 0u, 11u, 0x00u, 0u, 0u, 0xd1u, 0x000000u},
    {0x80030401u, 0x95000100u, 1u, 0u, 0x03u, 4u, 1u, 0x95u, 0x000100u},
    {0x80060102u, 0x19000000u, 1u, 0u, 0x06u, 1u, 2u, 0x19u, 0x000000u},
    {0x80020503u, 0xda050000u, 1u, 0u, 0x02u, 5u, 3u, 0xdau, 0x050000u},
    {0x80060104u, 0x59000000u, 1u, 0u, 0x06u, 1u, 4u, 0x59u, 0x000000u},
    {0x09200405u, 0xe8001000u, 0u, 9u, 0x20u, 4u, 5u, 0xe8u, 0x001000u},
    {0x04c70106u, 0x98000000u, 0u, 4u, 0xc7u, 1u, 6u, 0x98u, 0x000000u},
    {0x80060107u, 0x59000000u, 1u, 0u, 0x06u, 1u, 7u, 0x59u, 0x000000u},
    {0x07020c08u, 0x60fffffcu, 0u, 7u, 0x02u, 12u, 8u, 0x60u, 0xfffffcu}
};

static const golden_record showcase_golden[] = {
    {0x80030600u, 0x25000100u, 1u, 0u, 0x03u, 6u, 0u, 0x25u, 0x000100u},
    {0x80060101u, 0x48000000u, 1u, 0u, 0x06u, 1u, 1u, 0x48u, 0x000000u},
    {0x80020502u, 0x12050000u, 1u, 0u, 0x02u, 5u, 2u, 0x12u, 0x050000u},
    {0x80060103u, 0x33000000u, 1u, 0u, 0x06u, 1u, 3u, 0x33u, 0x000000u},
    {0x09200404u, 0x96001000u, 0u, 9u, 0x20u, 4u, 4u, 0x96u, 0x001000u},
    {0x04c70105u, 0x03000000u, 0u, 4u, 0xc7u, 1u, 5u, 0x03u, 0x000000u}
};

static int matches_golden(const baosieve_audit_record *actual,
                          const golden_record *expected)
{
    return actual->allowed == expected->allowed &&
           actual->reason == expected->reason &&
           actual->opcode == expected->opcode &&
           actual->length == expected->length &&
           actual->sequence == expected->sequence &&
           actual->x31_low8 == expected->x31_low8 &&
           actual->address == expected->address;
}

static int check_golden_vectors(const golden_record *golden, size_t count)
{
    size_t i;
    for (i = 0u; i < count; ++i) {
        baosieve_audit_record decoded =
            baosieve_audit_decode(golden[i].word0, golden[i].word1);
        if (!matches_golden(&decoded, &golden[i])) {
            return 0;
        }
    }
    return 1;
}

static int run_self_test(void)
{
    record_list evidence = {NULL, 0u, 0u};
    size_t i;
    int ok = check_golden_vectors(physical_golden,
                                  sizeof(physical_golden) /
                                      sizeof(physical_golden[0])) &&
             check_golden_vectors(showcase_golden,
                                  sizeof(showcase_golden) /
                                      sizeof(showcase_golden[0]));

    if (!ok) {
        fprintf(stderr, "FAIL self-test: golden audit decode mismatch\n");
        return 1;
    }
    if (!parse_file("evidence/dabao-live.log", &evidence) ||
        evidence.count != sizeof(physical_golden) /
                              sizeof(physical_golden[0])) {
        fprintf(stderr, "FAIL self-test: expected nine records in evidence/dabao-live.log\n");
        free(evidence.items);
        return 1;
    }
    for (i = 0u; i < evidence.count; ++i) {
        if (!matches_golden(&evidence.items[i], &physical_golden[i])) {
            fprintf(stderr, "FAIL self-test: evidence record %u mismatch\n",
                    (unsigned)i);
            free(evidence.items);
            return 1;
        }
    }
    free(evidence.items);
    printf("PASS --self-test: %u Dabao evidence records and %u showcase records\n",
           (unsigned)(sizeof(physical_golden) / sizeof(physical_golden[0])),
           (unsigned)(sizeof(showcase_golden) / sizeof(showcase_golden[0])));
    return 0;
}

static void usage(const char *program)
{
    fprintf(stderr,
            "Usage: %s --self-test | [--input FILE] [FILE ...] [WORD0 WORD1 ...]\n"
            "       %s [WORD0 WORD1 ...]  (read hex pairs from stdin if empty)\n"
            "FILE may be '-' for stdin. Words may be 8-digit hex or 0x-prefixed.\n",
            program, program);
}

int main(int argc, char **argv)
{
    record_list records = {NULL, 0u, 0u};
    uint32_t *words = NULL;
    size_t word_count = 0u;
    size_t word_capacity = 0u;
    int had_input = 0;
    int i;
    int result = 0;

    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        return run_self_test();
    }
    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        const char *path = NULL;
        uint32_t value;

        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            usage(argv[0]);
            free(records.items);
            free(words);
            return 0;
        }
        if (strcmp(arg, "--input") == 0) {
            if (++i >= argc) {
                usage(argv[0]);
                result = 2;
                goto done;
            }
            path = argv[i];
        } else if (parse_cli_word(arg, &value)) {
            uint32_t *grown;
            size_t capacity;
            had_input = 1;
            if (word_count == word_capacity) {
                capacity = (word_capacity == 0u) ? 16u : word_capacity * 2u;
                grown = (uint32_t *)realloc(words,
                                           capacity * sizeof(*words));
                if (grown == NULL) {
                    fprintf(stderr, "error: out of memory\n");
                    result = 1;
                    goto done;
                }
                words = grown;
                word_capacity = capacity;
            }
            words[word_count++] = value;
            continue;
        } else {
            path = arg;
        }
        had_input = 1;
        if (!parse_file(path, &records)) {
            result = 1;
            goto done;
        }
    }
    if (word_count % 2u != 0u) {
        fprintf(stderr, "error: CLI audit words must be provided in pairs\n");
        result = 2;
        goto done;
    }
    for (i = 0; (size_t)i < word_count; i += 2) {
        if (!append_record(&records, words[i], words[(size_t)i + 1u])) {
            result = 1;
            goto done;
        }
    }
    if (!had_input) {
        if (!parse_file("-", &records)) {
            result = 1;
            goto done;
        }
    }
    if (records.count == 0u) {
        fprintf(stderr, "error: no audit records found\n");
        result = 1;
        goto done;
    }
    print_records(&records);

done:
    free(records.items);
    free(words);
    return result;
}

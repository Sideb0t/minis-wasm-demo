/*
 * Fixture-only ARM64 test runner for one synthetic MH_EXECUTE + MH_DYLIB pair.
 *
 * This is deliberately separate from app_macho_exec: it accepts no IPA, paths
 * are supplied explicitly, and every header, command, segment, fixup, export,
 * byte of reachable code, and bind is checked against one known fixture before
 * any executable mapping is created. It is a QEMU regression harness, not dyld,
 * not a sandbox, and not a runner for real iOS apps.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define MH_MAGIC_64 0xfeedfacfu
#define CPU_TYPE_ARM64 0x0100000cu
#define MH_EXECUTE 2u
#define MH_DYLIB 6u
#define LC_SEGMENT_64 0x19u
#define LC_LOAD_DYLIB 0x0cu
#define LC_ID_DYLIB 0x0du
#define LC_DYLD_EXPORTS_TRIE 0x80000033u
#define LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define LC_MAIN 0x80000028u
#define LC_BUILD_VERSION 0x32u
#define PLATFORM_IOS 2u
#define PAGE_BYTES 0x4000ull
#define MAIN_BASE 0x100000000ull
#define DYLIB_BASE 0x200000000ull
#define MAIN_LINKEDIT_FILEOFF (2ull * PAGE_BYTES)
#define DYLIB_LINKEDIT_FILEOFF PAGE_BYTES
#define MAIN_ENTRYOFF 0x300ull
#define DYLIB_ANSWER_OFFSET 0x400ull
#define MAIN_FIXUPS_BYTES 79u
#define DYLIB_EXPORTS_BYTES 15u
#define MAIN_FILE_BYTES (MAIN_LINKEDIT_FILEOFF + MAIN_FIXUPS_BYTES)
#define DYLIB_FILE_BYTES (DYLIB_LINKEDIT_FILEOFF + DYLIB_EXPORTS_BYTES)
#define MAIN_COMMANDS 7u
#define DYLIB_COMMANDS 5u
#define MAIN_SPAN (3u * PAGE_BYTES)
#define DYLIB_SPAN (2u * PAGE_BYTES)
#define MAX_FIXTURE_BYTES 0x10000u
#define VM_PROT_READ 1u
#define VM_PROT_WRITE 2u
#define VM_PROT_EXECUTE 4u

static const char INSTALL_NAME[] = "@rpath/libAnswer.dylib";
static const char IMPORT_NAME[] = "answer";
static const uint8_t MAIN_CALL_CODE[24] = {
    0xfd, 0x7b, 0xbf, 0xa9, /* stp x29, x30, [sp, #-16]! */
    0x30, 0x00, 0x00, 0x90, /* adrp x16, __DATA page */
    0x10, 0x02, 0x40, 0xf9, /* ldr x16, [x16] */
    0x00, 0x02, 0x3f, 0xd6, /* blr x16 */
    0xfd, 0x7b, 0xc1, 0xa8, /* ldp x29, x30, [sp], #16 */
    0xc0, 0x03, 0x5f, 0xd6  /* ret */
};
static const uint8_t ANSWER_CODE[8] = {
    0x40, 0x05, 0x80, 0x52, /* mov w0, #42 */
    0xc0, 0x03, 0x5f, 0xd6  /* ret */
};
static const uint8_t EXPORT_TRIE[DYLIB_EXPORTS_BYTES] = {
    0x00, 0x01, 'a', 'n', 's', 'w', 'e', 'r', 0x00, 0x0a,
    0x03, 0x00, 0x80, 0x08, 0x00
};

typedef struct {
    const uint8_t *name;
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
} expected_segment;

typedef struct {
    uint8_t *base;
    size_t span;
} mapped_image;

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int fail(const char *message) {
    fprintf(stderr, "synthetic_pair_runner: %s\n", message);
    return 1;
}

static int load_fixture(const char *path, size_t maximum,
                        uint8_t **out, size_t *size_out) {
    FILE *file = fopen(path, "rb");
    if (!file)
        return -1;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long length = ftell(file);
    if (length <= 0 || (unsigned long)length > maximum ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    uint8_t *data = (uint8_t *)malloc((size_t)length);
    if (!data) {
        fclose(file);
        return -1;
    }
    size_t got = fread(data, 1, (size_t)length, file);
    int close_result = fclose(file);
    if (got != (size_t)length || close_result != 0) {
        free(data);
        return -1;
    }
    *out = data;
    *size_out = (size_t)length;
    return 0;
}

static int bytes_are_zero(const uint8_t *data, size_t start, size_t end) {
    if (start > end)
        return 0;
    for (size_t i = start; i < end; i++) {
        if (data[i] != 0)
            return 0;
    }
    return 1;
}

static int validate_header(const uint8_t *image, size_t length,
                           uint32_t file_type, uint32_t commands,
                           size_t expected_file_bytes, size_t *command_end_out) {
    if (length != expected_file_bytes || length > MAX_FIXTURE_BYTES || length < 32)
        return -1;
    if (rd32(image) != MH_MAGIC_64 || rd32(image + 4) != CPU_TYPE_ARM64 ||
        rd32(image + 8) != 0 || rd32(image + 12) != file_type ||
        rd32(image + 16) != commands || rd32(image + 24) != 0 ||
        rd32(image + 28) != 0)
        return -1;
    uint32_t command_bytes = rd32(image + 20);
    if (command_bytes > 2048u || command_bytes > length - 32u)
        return -1;
    *command_end_out = 32u + command_bytes;
    return 0;
}

static int validate_segment(const uint8_t *image, size_t command_at,
                            size_t command_end, const expected_segment *expected,
                            size_t *next_command_out) {
    if (command_at > command_end || command_end - command_at < 72u)
        return -1;
    const uint8_t *cmd = image + command_at;
    if (rd32(cmd) != LC_SEGMENT_64 || rd32(cmd + 4) != 72u ||
        memcmp(cmd + 8, expected->name, strlen((const char *)expected->name)) != 0)
        return -1;
    size_t name_len = strlen((const char *)expected->name);
    for (size_t i = name_len; i < 16u; i++) {
        if (cmd[8 + i] != 0)
            return -1;
    }
    if (rd64(cmd + 24) != expected->vmaddr ||
        rd64(cmd + 32) != expected->vmsize ||
        rd64(cmd + 40) != expected->fileoff ||
        rd64(cmd + 48) != expected->filesize ||
        rd32(cmd + 56) != expected->maxprot ||
        rd32(cmd + 60) != expected->initprot ||
        rd32(cmd + 64) != 0 || rd32(cmd + 68) != 0)
        return -1;
    *next_command_out = command_at + 72u;
    return 0;
}

static int validate_string_command(const uint8_t *image, size_t command_at,
                                   size_t command_end, uint32_t expected_command,
                                   size_t *next_command_out) {
    if (command_at > command_end || command_end - command_at < 24u)
        return -1;
    const uint8_t *cmd = image + command_at;
    uint32_t command_size = rd32(cmd + 4);
    size_t value_len = strlen(INSTALL_NAME);
    size_t expected_size = (24u + value_len + 1u + 7u) & ~(size_t)7u;
    if (rd32(cmd) != expected_command || command_size != expected_size ||
        command_size > command_end - command_at || rd32(cmd + 8) != 24u ||
        rd32(cmd + 12) != 0 || rd32(cmd + 16) != 0 || rd32(cmd + 20) != 0)
        return -1;
    if (memcmp(cmd + 24, INSTALL_NAME, value_len) != 0 || cmd[24 + value_len] != 0)
        return -1;
    for (size_t i = 24u + value_len + 1u; i < command_size; i++) {
        if (cmd[i] != 0)
            return -1;
    }
    *next_command_out = command_at + command_size;
    return 0;
}

static int validate_build_version(const uint8_t *image, size_t command_at,
                                  size_t command_end, size_t *next_command_out) {
    if (command_at > command_end || command_end - command_at < 24u)
        return -1;
    const uint8_t *cmd = image + command_at;
    if (rd32(cmd) != LC_BUILD_VERSION || rd32(cmd + 4) != 24u ||
        rd32(cmd + 8) != PLATFORM_IOS || rd32(cmd + 12) != 0x000d0000u ||
        rd32(cmd + 16) != 0x000d0000u || rd32(cmd + 20) != 0)
        return -1;
    *next_command_out = command_at + 24u;
    return 0;
}

static int validate_main(const uint8_t *image, size_t length, size_t *command_end_out) {
    if (validate_header(image, length, MH_EXECUTE, MAIN_COMMANDS,
                        MAIN_FILE_BYTES, command_end_out) != 0)
        return -1;
    const expected_segment expected[] = {
        {(const uint8_t *)"__TEXT", MAIN_BASE, PAGE_BYTES, 0, PAGE_BYTES, 7, 5},
        {(const uint8_t *)"__DATA", MAIN_BASE + PAGE_BYTES, PAGE_BYTES,
         PAGE_BYTES, 8, 3, 3},
        {(const uint8_t *)"__LINKEDIT", MAIN_BASE + 2 * PAGE_BYTES, PAGE_BYTES,
         MAIN_LINKEDIT_FILEOFF, MAIN_FIXUPS_BYTES, 1, 1},
    };
    size_t at = 32u;
    for (size_t i = 0; i < 3u; i++) {
        if (validate_segment(image, at, *command_end_out, &expected[i], &at) != 0)
            return -1;
    }
    if (validate_string_command(image, at, *command_end_out, LC_LOAD_DYLIB, &at) != 0)
        return -1;
    if (at > *command_end_out || *command_end_out - at < 24u ||
        rd32(image + at) != LC_MAIN || rd32(image + at + 4) != 24u ||
        rd64(image + at + 8) != MAIN_ENTRYOFF || rd64(image + at + 16) != 0)
        return -1;
    at += 24u;
    if (validate_build_version(image, at, *command_end_out, &at) != 0)
        return -1;
    if (at > *command_end_out || *command_end_out - at < 16u ||
        rd32(image + at) != LC_DYLD_CHAINED_FIXUPS || rd32(image + at + 4) != 16u ||
        rd32(image + at + 8) != MAIN_LINKEDIT_FILEOFF ||
        rd32(image + at + 12) != MAIN_FIXUPS_BYTES)
        return -1;
    at += 16u;
    if (at != *command_end_out)
        return -1;
    if (!bytes_are_zero(image, *command_end_out, MAIN_ENTRYOFF) ||
        memcmp(image + MAIN_ENTRYOFF, MAIN_CALL_CODE, sizeof MAIN_CALL_CODE) != 0 ||
        !bytes_are_zero(image, MAIN_ENTRYOFF + sizeof MAIN_CALL_CODE, PAGE_BYTES) ||
        !bytes_are_zero(image, PAGE_BYTES + 8u, 2u * PAGE_BYTES))
        return -1;
    return 0;
}

static int validate_fixups_and_bind(const uint8_t *main_image,
                                    int *ordinal_out, const char **symbol_out) {
    const uint8_t *blob = main_image + MAIN_LINKEDIT_FILEOFF;
    if (rd32(blob) != 0u || rd32(blob + 4) != 28u ||
        rd32(blob + 8) != 68u || rd32(blob + 12) != 72u ||
        rd32(blob + 16) != 1u || rd32(blob + 20) != 1u ||
        rd32(blob + 24) != 0u)
        return -1;
    const uint8_t *starts = blob + 28u;
    if (rd32(starts) != 3u || rd32(starts + 4) != 0u ||
        rd32(starts + 8) != 16u || rd32(starts + 12) != 0u)
        return -1;
    const uint8_t *segment = starts + 16u;
    if (rd32(segment) != 24u || (uint16_t)(segment[4] | (segment[5] << 8)) != PAGE_BYTES ||
        (uint16_t)(segment[6] | (segment[7] << 8)) != 6u ||
        rd64(segment + 8) != PAGE_BYTES || rd32(segment + 16) != 0u ||
        (uint16_t)(segment[20] | (segment[21] << 8)) != 1u ||
        (uint16_t)(segment[22] | (segment[23] << 8)) != 0u)
        return -1;
    uint32_t import_record = rd32(blob + 68u);
    int ordinal = (int)(int8_t)(import_record & 0xffu);
    uint32_t weak = (import_record >> 8) & 1u;
    uint32_t name_offset = import_record >> 9;
    if (ordinal != 1 || weak != 0u || name_offset != 0u ||
        memcmp(blob + 72u, IMPORT_NAME, sizeof IMPORT_NAME) != 0)
        return -1;
    uint64_t chained_pointer = rd64(main_image + PAGE_BYTES);
    uint32_t bind_bit = (uint32_t)(chained_pointer >> 63);
    uint32_t import_index = (uint32_t)(chained_pointer & 0x00ffffffu);
    uint32_t next = (uint32_t)((chained_pointer >> 51) & 0x7ffu);
    if (bind_bit != 1u || import_index != 0u || next != 0u ||
        chained_pointer != (1ull << 63))
        return -1;
    *ordinal_out = ordinal;
    *symbol_out = IMPORT_NAME;
    return 0;
}

static int validate_dylib(const uint8_t *image, size_t length, size_t *command_end_out) {
    if (validate_header(image, length, MH_DYLIB, DYLIB_COMMANDS,
                        DYLIB_FILE_BYTES, command_end_out) != 0)
        return -1;
    const expected_segment expected[] = {
        {(const uint8_t *)"__TEXT", DYLIB_BASE, PAGE_BYTES, 0, PAGE_BYTES, 7, 5},
        {(const uint8_t *)"__LINKEDIT", DYLIB_BASE + PAGE_BYTES, PAGE_BYTES,
         DYLIB_LINKEDIT_FILEOFF, DYLIB_EXPORTS_BYTES, 1, 1},
    };
    size_t at = 32u;
    for (size_t i = 0; i < 2u; i++) {
        if (validate_segment(image, at, *command_end_out, &expected[i], &at) != 0)
            return -1;
    }
    if (validate_string_command(image, at, *command_end_out, LC_ID_DYLIB, &at) != 0)
        return -1;
    if (at > *command_end_out || *command_end_out - at < 16u ||
        rd32(image + at) != LC_DYLD_EXPORTS_TRIE || rd32(image + at + 4) != 16u ||
        rd32(image + at + 8) != DYLIB_LINKEDIT_FILEOFF ||
        rd32(image + at + 12) != DYLIB_EXPORTS_BYTES)
        return -1;
    at += 16u;
    if (validate_build_version(image, at, *command_end_out, &at) != 0 ||
        at != *command_end_out)
        return -1;
    if (!bytes_are_zero(image, *command_end_out, DYLIB_ANSWER_OFFSET) ||
        memcmp(image + DYLIB_ANSWER_OFFSET, ANSWER_CODE, sizeof ANSWER_CODE) != 0 ||
        !bytes_are_zero(image, DYLIB_ANSWER_OFFSET + sizeof ANSWER_CODE, PAGE_BYTES) ||
        memcmp(image + DYLIB_LINKEDIT_FILEOFF, EXPORT_TRIE, sizeof EXPORT_TRIE) != 0)
        return -1;
    return 0;
}

#if defined(__linux__) && defined(__aarch64__)
static int host_protection(uint32_t mach_prot) {
    int result = 0;
    if (mach_prot & VM_PROT_READ) result |= PROT_READ;
    if (mach_prot & VM_PROT_WRITE) result |= PROT_WRITE;
    if (mach_prot & VM_PROT_EXECUTE) result |= PROT_EXEC;
    return result;
}

static int map_pair_image(uint64_t address, size_t span,
                          const uint8_t *file, const expected_segment *segments,
                          size_t segment_count, mapped_image *out) {
    void *mapping = mmap((void *)(uintptr_t)address, span, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping == MAP_FAILED || (uint64_t)(uintptr_t)mapping != address) {
        if (mapping != MAP_FAILED)
            munmap(mapping, span);
        return -1;
    }
    out->base = (uint8_t *)mapping;
    out->span = span;
    for (size_t i = 0; i < segment_count; i++) {
        const expected_segment *segment = &segments[i];
        uint8_t *destination = out->base + (size_t)(segment->vmaddr - address);
        if (mprotect(destination, (size_t)segment->vmsize, PROT_READ | PROT_WRITE) != 0) {
            munmap(out->base, out->span);
            out->base = NULL;
            out->span = 0;
            return -1;
        }
        if (segment->filesize != 0)
            memcpy(destination, file + segment->fileoff, (size_t)segment->filesize);
        if (mprotect(destination, (size_t)segment->vmsize,
                     host_protection(segment->initprot)) != 0) {
            munmap(out->base, out->span);
            out->base = NULL;
            out->span = 0;
            return -1;
        }
    }
    return 0;
}
#endif

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <synthetic-main.macho> <synthetic-libAnswer.dylib>\n", argv[0]);
        return 2;
    }
    uint8_t *main_file = NULL;
    uint8_t *dylib_file = NULL;
    size_t main_length = 0;
    size_t dylib_length = 0;
    if (load_fixture(argv[1], MAIN_FILE_BYTES, &main_file, &main_length) != 0 ||
        load_fixture(argv[2], DYLIB_FILE_BYTES, &dylib_file, &dylib_length) != 0) {
        free(main_file);
        free(dylib_file);
        return fail("could not read the bounded fixture files");
    }
    size_t main_command_end = 0;
    size_t dylib_command_end = 0;
    int ordinal = 0;
    const char *symbol = NULL;
    if (validate_main(main_file, main_length, &main_command_end) != 0 ||
        validate_dylib(dylib_file, dylib_length, &dylib_command_end) != 0 ||
        validate_fixups_and_bind(main_file, &ordinal, &symbol) != 0) {
        free(main_file);
        free(dylib_file);
        return fail("input differs from the exact synthetic MH_EXECUTE/MH_DYLIB fixture; refused");
    }
    (void)main_command_end;
    (void)dylib_command_end;

#if defined(__linux__) && defined(__aarch64__)
    const expected_segment main_segments[] = {
        {(const uint8_t *)"__TEXT", MAIN_BASE, PAGE_BYTES, 0, PAGE_BYTES, 7, 5},
        {(const uint8_t *)"__DATA", MAIN_BASE + PAGE_BYTES, PAGE_BYTES, PAGE_BYTES, 8, 3, 3},
        {(const uint8_t *)"__LINKEDIT", MAIN_BASE + 2 * PAGE_BYTES, PAGE_BYTES,
         MAIN_LINKEDIT_FILEOFF, MAIN_FIXUPS_BYTES, 1, 1},
    };
    const expected_segment dylib_segments[] = {
        {(const uint8_t *)"__TEXT", DYLIB_BASE, PAGE_BYTES, 0, PAGE_BYTES, 7, 5},
        {(const uint8_t *)"__LINKEDIT", DYLIB_BASE + PAGE_BYTES, PAGE_BYTES,
         DYLIB_LINKEDIT_FILEOFF, DYLIB_EXPORTS_BYTES, 1, 1},
    };
    mapped_image main_map = {0};
    mapped_image dylib_map = {0};
    if (map_pair_image(MAIN_BASE, MAIN_SPAN, main_file, main_segments, 3, &main_map) != 0) {
        free(main_file);
        free(dylib_file);
        return fail("could not reserve/map the fixed synthetic main image");
    }
    if (map_pair_image(DYLIB_BASE, DYLIB_SPAN, dylib_file, dylib_segments, 2, &dylib_map) != 0) {
        munmap(main_map.base, main_map.span);
        free(main_file);
        free(dylib_file);
        return fail("could not reserve/map the fixed synthetic dylib image");
    }

    /* Ordinal 1 is the sole declared dependency; its ID matches that load name.
       The exact export trie maps `answer` to DYLIB_ANSWER_OFFSET. */
    uint64_t resolved_address = DYLIB_BASE + DYLIB_ANSWER_OFFSET;
    memcpy(main_map.base + PAGE_BYTES, &resolved_address, sizeof resolved_address);
    free(main_file);
    free(dylib_file);

    uint8_t *entry = main_map.base + MAIN_ENTRYOFF;
    uint8_t *answer = dylib_map.base + DYLIB_ANSWER_OFFSET;
    __builtin___clear_cache((char *)entry, (char *)entry + sizeof MAIN_CALL_CODE);
    __builtin___clear_cache((char *)answer, (char *)answer + sizeof ANSWER_CODE);
    typedef int (*entry_fn)(void);
    int result = ((entry_fn)entry)();
    munmap(dylib_map.base, dylib_map.span);
    munmap(main_map.base, main_map.span);
    if (result != 42)
        return fail("synthetic cross-image call returned an unexpected value");
    printf("SYNTHETIC_DYLIB_CALL_OK return=%d ordinal=%d symbol=%s fixture-only=1\n",
           result, ordinal, symbol);
    return 0;
#else
    free(main_file);
    free(dylib_file);
    printf("SYNTHETIC_PAIR_VALIDATED target=arm64 execution=skipped\n");
    return 0;
#endif
}

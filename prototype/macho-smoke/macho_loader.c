/*
 * Tiny, deliberately non-general Mach-O smoke loader.
 *
 * It accepts only the generated two-segment ARM64 fixture. On Linux/AArch64 it
 * maps __TEXT and __DATA separately, copies file-backed bytes, leaves the
 * __DATA zero-fill tail cleared, applies final per-segment protections, then
 * calls the fixture's exact two-instruction return-42 entry point. No arbitrary
 * app code is executed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#define MH_MAGIC_64 0xfeedfacfu
#define CPU_TYPE_ARM64 0x0100000cu
#define MH_EXECUTE 2u
#define LC_SEGMENT_64 0x19u
#define LC_MAIN 0x80000028u
#define FIXTURE_BYTES 16400u
#define FIXTURE_ENTRY 256u
#define PAGE_BYTES 0x4000u
#define TEXT_VMADDR 0x100000000ull
#define DATA_VMADDR (TEXT_VMADDR + PAGE_BYTES)
#define DATA_FILEOFF PAGE_BYTES
#define DATA_FILESIZE 16u
#define MAPPING_BYTES (2u * PAGE_BYTES)

static const uint8_t TEXT_NAME[16] = "__TEXT";
static const uint8_t DATA_NAME[16] = "__DATA";
static const uint8_t TEST_CODE[8] = {
    0x40, 0x05, 0x80, 0x52, /* movz w0, #42 */
    0xc0, 0x03, 0x5f, 0xd6  /* ret x30 */
};
static const uint8_t LINKED_TEST_CODE[16] = {
    0x02, 0x00, 0x00, 0x14, /* b from entry to the adjacent _answer body */
    0x1f, 0x20, 0x03, 0xd5, /* nop */
    0x40, 0x05, 0x80, 0x52, /* _answer: movz w0, #42 */
    0xc0, 0x03, 0x5f, 0xd6  /* ret x30 */
};
static const uint8_t DATA_MARKER[DATA_FILESIZE] = {
    'D', 'A', 'T', 'A', '_', 'S', 'E', 'G', 'M', 'E', 'N', 'T', '_', 'O', 'K', '!'
};

typedef struct {
    uint8_t name[16];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
} segment_info;

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int fail(const char *message) {
    fprintf(stderr, "macho_loader: %s\n", message);
    return 1;
}

static int load_file(const char *path, uint8_t **out, size_t *size_out) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        fprintf(stderr, "macho_loader: cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long length = ftell(file);
    if (length < 0 || (unsigned long)length > 1024ul * 1024ul ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    uint8_t *bytes = (uint8_t *)malloc((size_t)length ? (size_t)length : 1);
    if (!bytes) {
        fclose(file);
        return -1;
    }
    size_t got = fread(bytes, 1, (size_t)length, file);
    int close_result = fclose(file);
    if (got != (size_t)length || close_result != 0) {
        free(bytes);
        return -1;
    }
    *out = bytes;
    *size_out = (size_t)length;
    return 0;
}

static int validate_fixture(const uint8_t *image, size_t length,
                            segment_info segments[2], uint64_t *entryoff_out,
                            const char **code_kind_out) {
    if (length != FIXTURE_BYTES)
        return fail("only the generated two-segment smoke fixture is accepted");
    if (rd32(image) != MH_MAGIC_64)
        return fail("expected little-endian Mach-O 64-bit magic");
    if (rd32(image + 4) != CPU_TYPE_ARM64 || rd32(image + 8) != 0)
        return fail("fixture is not CPU_TYPE_ARM64 / CPU_SUBTYPE_ARM64_ALL");
    if (rd32(image + 12) != MH_EXECUTE)
        return fail("fixture is not MH_EXECUTE");
    if (rd32(image + 16) != 3 || rd32(image + 20) != 168)
        return fail("expected two segment commands and one LC_MAIN");
    if (rd32(image + 24) != 0 || rd32(image + 28) != 0)
        return fail("unexpected Mach-O header flags");

    size_t command_at = 32;
    size_t command_end = command_at + rd32(image + 20);
    unsigned segment_count = 0;
    unsigned main_count = 0;
    uint64_t entryoff = UINT64_MAX;
    uint64_t stacksize = UINT64_MAX;

    for (uint32_t index = 0; index < rd32(image + 16); index++) {
        if (command_at + 8 > command_end)
            return fail("truncated load command");
        uint32_t command = rd32(image + command_at);
        uint32_t command_size = rd32(image + command_at + 4);
        if (command_size < 8 || command_size % 8 != 0 ||
            command_at + command_size > command_end)
            return fail("invalid load-command size");

        if (command == LC_SEGMENT_64) {
            if (command_size != 72 || segment_count >= 2)
                return fail("expected exactly two plain LC_SEGMENT_64 commands");
            const uint8_t *segment = image + command_at;
            segment_info *out = &segments[segment_count++];
            memcpy(out->name, segment + 8, sizeof out->name);
            out->vmaddr = rd64(segment + 24);
            out->vmsize = rd64(segment + 32);
            out->fileoff = rd64(segment + 40);
            out->filesize = rd64(segment + 48);
            out->maxprot = rd32(segment + 56);
            out->initprot = rd32(segment + 60);
            uint32_t nsects = rd32(segment + 64);
            uint32_t flags = rd32(segment + 68);
            if (nsects != 0 || flags != 0)
                return fail("sections and segment flags are not supported");
        } else if (command == LC_MAIN) {
            if (command_size != 24 || main_count++)
                return fail("expected exactly one LC_MAIN command");
            entryoff = rd64(image + command_at + 8);
            stacksize = rd64(image + command_at + 16);
        } else {
            return fail("unsupported load command; this is not a general-purpose loader");
        }
        command_at += command_size;
    }
    if (command_at != command_end || segment_count != 2 || main_count != 1)
        return fail("expected exactly __TEXT, __DATA, and one LC_MAIN");

    if (memcmp(segments[0].name, TEXT_NAME, sizeof TEXT_NAME) != 0 ||
        segments[0].vmaddr != TEXT_VMADDR || segments[0].vmsize != PAGE_BYTES ||
        segments[0].fileoff != 0 || segments[0].filesize != PAGE_BYTES ||
        segments[0].maxprot != 7 || segments[0].initprot != 5)
        return fail("unexpected __TEXT segment layout or protections");
    if (memcmp(segments[1].name, DATA_NAME, sizeof DATA_NAME) != 0 ||
        segments[1].vmaddr != DATA_VMADDR || segments[1].vmsize != PAGE_BYTES ||
        segments[1].fileoff != DATA_FILEOFF || segments[1].filesize != DATA_FILESIZE ||
        segments[1].maxprot != 3 || segments[1].initprot != 3)
        return fail("unexpected __DATA segment layout or protections");
    if (entryoff != FIXTURE_ENTRY || stacksize != 0)
        return fail("unexpected LC_MAIN entry or requested stack size");
    if (entryoff < segments[0].fileoff ||
        entryoff + sizeof LINKED_TEST_CODE > segments[0].fileoff + segments[0].filesize)
        return fail("LC_MAIN does not resolve to file-backed executable __TEXT");
    const char *code_kind = NULL;
    if (memcmp(image + entryoff, TEST_CODE, sizeof TEST_CODE) == 0)
        code_kind = "direct";
    else if (memcmp(image + entryoff, LINKED_TEST_CODE, sizeof LINKED_TEST_CODE) == 0)
        code_kind = "symbol-linked";
    else
        return fail("code differs from the safe return-42 fixture; refusing to execute");
    if (memcmp(image + DATA_FILEOFF, DATA_MARKER, sizeof DATA_MARKER) != 0)
        return fail("__DATA file contents differ from the generated test marker");
    *entryoff_out = entryoff;
    *code_kind_out = code_kind;
    return 0;
}

#if defined(__linux__) && defined(__aarch64__)
static int host_protection(uint32_t mach_prot) {
    int result = 0;
    if (mach_prot & 1u) result |= PROT_READ;
    if (mach_prot & 2u) result |= PROT_WRITE;
    if (mach_prot & 4u) result |= PROT_EXEC;
    return result;
}
#endif

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <generated-two-segment.macho>\n", argv[0]);
        return 2;
    }
    uint8_t *image = NULL;
    size_t length = 0;
    if (load_file(argv[1], &image, &length) != 0)
        return fail("could not read input file");

    segment_info segments[2] = {0};
    uint64_t entryoff = 0;
    const char *code_kind = NULL;
    if (validate_fixture(image, length, segments, &entryoff, &code_kind) != 0) {
        free(image);
        return 1;
    }
    printf("MACHO_VALID format=MH_EXECUTE target=arm64 segments=2 code=%s entryoff=%llu text_bytes=%llu data_file=%llu data_vm=%llu\n",
           code_kind,
           (unsigned long long)entryoff,
           (unsigned long long)segments[0].vmsize,
           (unsigned long long)segments[1].filesize,
           (unsigned long long)segments[1].vmsize);

#if defined(__linux__) && defined(__aarch64__)
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0 || segments[0].vmaddr % (uint64_t)page_size != 0 ||
        segments[0].vmsize % (uint64_t)page_size != 0 ||
        segments[1].vmaddr % (uint64_t)page_size != 0 ||
        segments[1].vmsize % (uint64_t)page_size != 0) {
        free(image);
        return fail("segment mapping is incompatible with the host page size");
    }

    uint64_t base_vmaddr = segments[0].vmaddr;
    uint64_t image_span = segments[1].vmaddr + segments[1].vmsize - base_vmaddr;
    if (image_span != MAPPING_BYTES || image_span > SIZE_MAX) {
        free(image);
        return fail("unexpected or unrepresentable virtual mapping span");
    }
    uint8_t *memory = (uint8_t *)mmap(NULL, (size_t)image_span, PROT_NONE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        free(image);
        return fail("mmap of test image failed");
    }

    for (size_t index = 0; index < 2; index++) {
        uint64_t relative = segments[index].vmaddr - base_vmaddr;
        uint8_t *destination = memory + relative;
        if (mprotect(destination, (size_t)segments[index].vmsize,
                     PROT_READ | PROT_WRITE) != 0) {
            munmap(memory, (size_t)image_span);
            free(image);
            return fail("could not make a segment writable for initial copy");
        }
        memcpy(destination, image + segments[index].fileoff,
               (size_t)segments[index].filesize);
        if (mprotect(destination, (size_t)segments[index].vmsize,
                     host_protection(segments[index].initprot)) != 0) {
            munmap(memory, (size_t)image_span);
            free(image);
            return fail("could not apply final per-segment protections");
        }
    }

    const uint8_t *mapped_data = memory + (segments[1].vmaddr - base_vmaddr);
    if (memcmp(mapped_data, DATA_MARKER, sizeof DATA_MARKER) != 0 ||
        mapped_data[DATA_FILESIZE] != 0 ||
        mapped_data[segments[1].vmsize - 1] != 0) {
        munmap(memory, (size_t)image_span);
        free(image);
        return fail("mapped __DATA bytes or zero-fill tail did not match the fixture");
    }

    uint64_t entry_vmaddr = segments[0].vmaddr + (entryoff - segments[0].fileoff);
    uint8_t *entry_address = memory + (entry_vmaddr - base_vmaddr);
    free(image);
    __builtin___clear_cache((char *)entry_address, (char *)entry_address + sizeof LINKED_TEST_CODE);
    typedef int (*entry_fn)(void);
    int result = ((entry_fn)entry_address)();
    munmap(memory, (size_t)image_span);
    if (result != 42) {
        fprintf(stderr, "macho_loader: ARM64 entry test returned %d, expected 42\n", result);
        return 1;
    }
    printf("ARM64_ENTRY_EXEC_OK result=42 segments=2 data=OK zerofill=OK code=%s\n", code_kind);
    return 0;
#else
#if defined(__x86_64__)
    const char *host = "x86_64";
#elif defined(__i386__)
    const char *host = "i386";
#else
    const char *host = "non-AArch64";
#endif
    free(image);
    printf("NATIVE_EXEC_SKIPPED host=%s target=arm64 (image was not executed)\n", host);
    return 0;
#endif
}

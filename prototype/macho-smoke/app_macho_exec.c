/*
 * Constrained ARM64 iOS Mach-O entry runner for dependency-free MH_EXECUTE apps.
 *
 * This is not dyld or an iOS runtime. The Python IPA runner can first apply one
 * narrow chained-rebase subset; this helper itself only maps a thin,
 * little-endian, arm64-all iOS executable at its preferred VM addresses when
 * those addresses are free, rejects dynamic dependencies, encryption, and any
 * remaining dyld fixups, then calls LC_MAIN as a C main(argc, argv, envp, apple)
 * entry. It intentionally executes app code only on Linux/AArch64; other hosts
 * validate and refuse.
 *
 * App code runs with the helper's OS identity and is NOT sandboxed. Only run
 * software the user trusts. The Python wrapper adds time/resource limits, not
 * a security boundary.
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
#define LC_SEGMENT_64 0x19u
#define LC_LOAD_DYLIB 0x0cu
#define LC_LOAD_DYLINKER 0x0eu
#define LC_ID_DYLINKER 0x0fu
#define LC_LOAD_WEAK_DYLIB 0x80000018u
#define LC_REEXPORT_DYLIB 0x8000001fu
#define LC_LAZY_LOAD_DYLIB 0x20u
#define LC_LOAD_UPWARD_DYLIB 0x80000023u
#define LC_DYLD_INFO 0x22u
#define LC_DYLD_INFO_ONLY 0x80000022u
#define LC_ENCRYPTION_INFO_64 0x2cu
#define LC_BUILD_VERSION 0x32u
#define LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define LC_MAIN 0x80000028u
#define LC_VERSION_MIN_IPHONEOS 0x25u
#define MAX_FILE_BYTES (512ull * 1024ull * 1024ull)
#define MAX_COMMAND_BYTES (4u * 1024u * 1024u)
#define MAX_COMMANDS 8192u
#define MAX_SEGMENTS 256u
#define MAX_IMAGE_SPAN (512ull * 1024ull * 1024ull)

#define VM_PROT_READ 1u
#define VM_PROT_WRITE 2u
#define VM_PROT_EXECUTE 4u

typedef struct {
    char name[17];
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t maxprot;
    uint32_t initprot;
    size_t map_offset;
    int should_map;
} segment_info;

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

static int add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > UINT64_MAX - a)
        return 1;
    *out = a + b;
    return 0;
}

static int fail(const char *message) {
    fprintf(stderr, "app_macho_exec: %s\n", message);
    return 1;
}

static int load_file(const char *path, uint8_t **out, size_t *size_out) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        fprintf(stderr, "app_macho_exec: cannot open input: %s\n", strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -1;
    }
    long length = ftell(file);
    if (length < 32 || (uint64_t)length > MAX_FILE_BYTES ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return -1;
    }
    uint8_t *bytes = (uint8_t *)malloc((size_t)length);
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

static int range_inside(uint64_t offset, uint64_t size, uint64_t total) {
    return offset <= total && size <= total - offset;
}

static int unsupported_command(uint32_t command) {
    return command == LC_LOAD_DYLIB || command == LC_LOAD_DYLINKER ||
           command == LC_ID_DYLINKER || command == LC_LOAD_WEAK_DYLIB ||
           command == LC_REEXPORT_DYLIB || command == LC_LAZY_LOAD_DYLIB ||
           command == LC_LOAD_UPWARD_DYLIB;
}

static int parse_image(const uint8_t *image, size_t length,
                       segment_info segments[MAX_SEGMENTS], size_t *segment_count_out,
                       uint64_t *entryoff_out, uint32_t *platform_out,
                       const char **reason_out) {
    if (length < 32 || rd32(image) != MH_MAGIC_64) {
        *reason_out = "expected little-endian 64-bit Mach-O";
        return -1;
    }
    if (rd32(image + 4) != CPU_TYPE_ARM64 || rd32(image + 8) != 0) {
        *reason_out = "only CPU_TYPE_ARM64 / CPU_SUBTYPE_ARM64_ALL is supported";
        return -1;
    }
    if (rd32(image + 12) != MH_EXECUTE) {
        *reason_out = "only MH_EXECUTE is supported";
        return -1;
    }
    uint32_t command_count = rd32(image + 16);
    uint32_t command_bytes = rd32(image + 20);
    if (command_count > MAX_COMMANDS || command_bytes > MAX_COMMAND_BYTES ||
        !range_inside(32, command_bytes, length)) {
        *reason_out = "invalid or oversized Mach-O load-command table";
        return -1;
    }

    size_t segment_count = 0;
    unsigned main_count = 0;
    uint64_t entryoff = 0;
    uint32_t platform = 0;
    size_t command_at = 32;
    size_t command_end = command_at + command_bytes;

    for (uint32_t index = 0; index < command_count; index++) {
        if (command_at > command_end || command_end - command_at < 8) {
            *reason_out = "truncated Mach-O load command";
            return -1;
        }
        uint32_t command = rd32(image + command_at);
        uint32_t command_size = rd32(image + command_at + 4);
        if (command_size < 8 || (command_size & 7u) != 0 ||
            command_size > command_end - command_at) {
            *reason_out = "invalid Mach-O load-command size";
            return -1;
        }
        const uint8_t *cmd = image + command_at;

        if (command == LC_SEGMENT_64) {
            if (command_size < 72 || segment_count >= MAX_SEGMENTS) {
                *reason_out = "truncated or excessive LC_SEGMENT_64 table";
                return -1;
            }
            uint32_t section_count = rd32(cmd + 64);
            if ((uint64_t)section_count * 80u > command_size - 72u) {
                *reason_out = "truncated Mach-O section table";
                return -1;
            }
            segment_info *segment = &segments[segment_count++];
            memcpy(segment->name, cmd + 8, 16);
            segment->name[16] = '\0';
            segment->vmaddr = rd64(cmd + 24);
            segment->vmsize = rd64(cmd + 32);
            segment->fileoff = rd64(cmd + 40);
            segment->filesize = rd64(cmd + 48);
            segment->maxprot = rd32(cmd + 56);
            segment->initprot = rd32(cmd + 60);
            segment->should_map = 0;
            uint64_t vm_end;
            if (segment->filesize > segment->vmsize ||
                !range_inside(segment->fileoff, segment->filesize, length) ||
                add_overflow_u64(segment->vmaddr, segment->vmsize, &vm_end) ||
                (segment->maxprot & ~7u) != 0 || (segment->initprot & ~7u) != 0 ||
                (segment->initprot & ~segment->maxprot) != 0 ||
                (segment->initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) ==
                    (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
                *reason_out = "invalid segment range or protections (initial W+X is refused)";
                return -1;
            }
        } else if (command == LC_MAIN) {
            if (command_size < 24 || main_count++) {
                *reason_out = "truncated or duplicate LC_MAIN command";
                return -1;
            }
            entryoff = rd64(cmd + 8);
        } else if (command == LC_BUILD_VERSION) {
            if (command_size < 24) {
                *reason_out = "truncated LC_BUILD_VERSION command";
                return -1;
            }
            platform = rd32(cmd + 8);
        } else if (command == LC_VERSION_MIN_IPHONEOS) {
            if (command_size < 16) {
                *reason_out = "truncated LC_VERSION_MIN_IPHONEOS command";
                return -1;
            }
            platform = 2;
        } else if (command == LC_ENCRYPTION_INFO_64) {
            if (command_size < 24) {
                *reason_out = "truncated LC_ENCRYPTION_INFO_64 command";
                return -1;
            }
            if (rd32(cmd + 16) != 0) {
                *reason_out = "encrypted Mach-O images cannot be executed";
                return -1;
            }
        } else if (command == LC_DYLD_CHAINED_FIXUPS) {
            if (command_size < 16) {
                *reason_out = "truncated LC_DYLD_CHAINED_FIXUPS command";
                return -1;
            }
            if (rd32(cmd + 12) != 0) {
                *reason_out = "chained dyld fixups are not yet supported by the executor";
                return -1;
            }
        } else if (command == LC_DYLD_INFO || command == LC_DYLD_INFO_ONLY) {
            if (command_size < 48) {
                *reason_out = "truncated LC_DYLD_INFO command";
                return -1;
            }
            for (unsigned table = 0; table < 4; table++) {
                if (rd32(cmd + 8 + table * 8 + 4) != 0) {
                    *reason_out = "classic dyld rebase/bind streams are not yet supported";
                    return -1;
                }
            }
        } else if (unsupported_command(command)) {
            *reason_out = "dynamic libraries and dyld are not yet supported";
            return -1;
        }
        command_at += command_size;
    }
    if (command_at != command_end || segment_count == 0 || main_count != 1) {
        *reason_out = "image must have valid segments and exactly one LC_MAIN";
        return -1;
    }
    if (platform != 2) {
        *reason_out = "only device iOS Mach-O images (not simulator/macOS) are supported";
        return -1;
    }

    uint64_t entry_end;
    int entry_found = 0;
    for (size_t i = 0; i < segment_count; i++) {
        segment_info *segment = &segments[i];
        if (segment->vmsize == 0)
            continue;
        /* __PAGEZERO and other address-reservation segments have no access. */
        if (segment->initprot == 0 && segment->filesize == 0)
            continue;
        segment->should_map = 1;
        uint64_t segment_file_end;
        if (add_overflow_u64(segment->fileoff, segment->filesize, &segment_file_end)) {
            *reason_out = "segment file range overflows";
            return -1;
        }
        if (entryoff >= segment->fileoff && entryoff < segment_file_end) {
            if ((segment->initprot & VM_PROT_EXECUTE) == 0) {
                *reason_out = "LC_MAIN is located in a non-executable segment";
                return -1;
            }
            entry_found = 1;
        }
    }
    if (!entry_found || add_overflow_u64(entryoff, 1, &entry_end) || entry_end > length) {
        *reason_out = "LC_MAIN does not map to file-backed executable code";
        return -1;
    }

    *segment_count_out = segment_count;
    *entryoff_out = entryoff;
    *platform_out = platform;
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

static int write_result_line(int fd, int result) {
    char message[64];
    int length = snprintf(message, sizeof message, "MACHO_APP_EXECUTED return=%d\n", result);
    if (length < 0 || (size_t)length >= sizeof message)
        return -1;
    size_t written = 0;
    while (written < (size_t)length) {
        ssize_t count = write(fd, message + written, (size_t)length - written);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        written += (size_t)count;
    }
    return 0;
}
#endif

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s <thin-ios-arm64-macho> <app-name> <result-fd>\n", argv[0]);
        return 2;
    }
    char *fd_end = NULL;
    errno = 0;
    long result_fd_value = strtol(argv[3], &fd_end, 10);
    if (errno != 0 || !fd_end || *fd_end != '\0' || result_fd_value < 3 || result_fd_value > INT_MAX)
        return fail("invalid app-result file descriptor");
    uint8_t *image = NULL;
    size_t length = 0;
    if (load_file(argv[1], &image, &length) != 0)
        return fail("could not read input or file exceeds 512 MiB");

    segment_info segments[MAX_SEGMENTS] = {0};
    size_t segment_count = 0;
    uint64_t entryoff = 0;
    uint32_t platform = 0;
    const char *reason = NULL;
    if (parse_image(image, length, segments, &segment_count, &entryoff,
                    &platform, &reason) != 0) {
        free(image);
        return fail(reason ? reason : "Mach-O validation failed");
    }
    (void)platform;

#if defined(__linux__) && defined(__aarch64__)
    long page_size_long = sysconf(_SC_PAGESIZE);
    if (page_size_long <= 0 || ((unsigned long)page_size_long & ((unsigned long)page_size_long - 1u)) != 0) {
        free(image);
        return fail("invalid host page size");
    }
    uint64_t page_size = (uint64_t)page_size_long;
    uint64_t base = UINT64_MAX;
    uint64_t end = 0;
    for (size_t i = 0; i < segment_count; i++) {
        segment_info *segment = &segments[i];
        if (!segment->should_map)
            continue;
        uint64_t segment_end;
        if ((segment->vmaddr % page_size) != 0 || (segment->vmsize % page_size) != 0 ||
            add_overflow_u64(segment->vmaddr, segment->vmsize, &segment_end)) {
            free(image);
            return fail("segment VM range is not host-page aligned or overflows");
        }
        if (segment->vmaddr < base) base = segment->vmaddr;
        if (segment_end > end) end = segment_end;
        for (size_t j = 0; j < i; j++) {
            if (!segments[j].should_map)
                continue;
            uint64_t prior_end = segments[j].vmaddr + segments[j].vmsize;
            if (segment->vmaddr < prior_end && segments[j].vmaddr < segment_end) {
                free(image);
                return fail("overlapping Mach-O segment VM ranges are refused");
            }
        }
    }
    if (base == UINT64_MAX || end <= base || end - base > MAX_IMAGE_SPAN || base < page_size) {
        free(image);
        return fail("Mach-O mapped image span is empty, too large, or unsafe");
    }
    uint64_t span64 = end - base;
    if (span64 > SIZE_MAX) {
        free(image);
        return fail("Mach-O mapped image span exceeds host address space");
    }
    size_t span = (size_t)span64;
    void *memory = mmap((void *)(uintptr_t)base, span, PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (memory == MAP_FAILED || (uint64_t)(uintptr_t)memory != base) {
        if (memory != MAP_FAILED)
            munmap(memory, span);
        free(image);
        return fail("preferred Mach-O VM addresses are unavailable; sliding needs dyld fixups");
    }

    for (size_t i = 0; i < segment_count; i++) {
        segment_info *segment = &segments[i];
        if (!segment->should_map)
            continue;
        uint8_t *destination = (uint8_t *)memory + (size_t)(segment->vmaddr - base);
        if (mprotect(destination, (size_t)segment->vmsize, PROT_READ | PROT_WRITE) != 0) {
            munmap(memory, span);
            free(image);
            return fail("could not prepare a segment for initial copying");
        }
        if (segment->filesize != 0)
            memcpy(destination, image + segment->fileoff, (size_t)segment->filesize);
        if (mprotect(destination, (size_t)segment->vmsize, host_protection(segment->initprot)) != 0) {
            munmap(memory, span);
            free(image);
            return fail("could not apply final per-segment protections");
        }
        segment->map_offset = (size_t)(segment->vmaddr - base);
    }

    uint64_t entry_vmaddr = 0;
    int entry_address_found = 0;
    for (size_t i = 0; i < segment_count; i++) {
        segment_info *segment = &segments[i];
        if (!segment->should_map || entryoff < segment->fileoff ||
            entryoff >= segment->fileoff + segment->filesize)
            continue;
        entry_vmaddr = segment->vmaddr + (entryoff - segment->fileoff);
        entry_address_found = 1;
        break;
    }
    if (!entry_address_found || entry_vmaddr < base || entry_vmaddr >= end) {
        munmap(memory, span);
        free(image);
        return fail("validated LC_MAIN did not resolve inside the mapped image");
    }

    typedef int (*app_main_fn)(int, char **, char **, char **);
    char *app_argv[2] = {(char *)argv[2], NULL};
    char *app_envp[1] = {NULL};
    char *app_apple[1] = {NULL};
    uint8_t *entry = (uint8_t *)memory + (size_t)(entry_vmaddr - base);
    free(image);
    __builtin___clear_cache((char *)entry, (char *)entry + 4);
    int result = ((app_main_fn)entry)(1, app_argv, app_envp, app_apple);
    if (write_result_line((int)result_fd_value, result) != 0) {
        munmap(memory, span);
        return fail("could not write app result to the dedicated result channel");
    }
    munmap(memory, span);
    return 0;
#else
    free(image);
    fprintf(stderr, "app_macho_exec: validated iOS ARM64 image, but execution requires Linux/AArch64\n");
    return 3;
#endif
}

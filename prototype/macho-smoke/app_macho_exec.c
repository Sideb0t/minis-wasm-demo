/*
 * Constrained ARM64 iOS Mach-O entry runner for a narrow MH_EXECUTE image set.
 *
 * This is not dyld or an iOS runtime. The helper maps a thin, little-endian,
 * arm64-all iOS executable at preferred VM addresses and supports either the
 * dependency-free path or one explicitly supplied MH_DYLIB with one bounded
 * chained bind. It refuses all other dependencies/fixups and encrypted images,
 * then calls LC_MAIN as a C main(argc, argv, envp, apple) entry. The supervisor
 * may stage only one worker-validated dylib at a fixed jail path; the production
 * /launch route remains disabled pending physical Minis sandbox validation.
 * App code runs only on Linux/AArch64; other hosts refuse.
 *
 * Production invocation is supported only through app_runner.py's chroot,
 * unprivileged-UID, namespace, resource-limit, and no_new_privs setup. This
 * helper installs a deny-by-default seccomp filter immediately before LC_MAIN.
 * The explicit QEMU fixture-only build bypasses that kernel filter for known
 * generated tests and must never be used as a production helper.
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
#include <stddef.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <dirent.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#if defined(__linux__) && defined(__aarch64__) && !defined(OPEN_MINIS_QEMU_FIXTURE_ONLY)
#define SANDBOX_POLICY_MARKER "APP_MACHO_EXEC_SANDBOX=seccomp-deny-default-v1"
#else
#define SANDBOX_POLICY_MARKER "APP_MACHO_EXEC_SANDBOX=unsupported"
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
#define LC_LOAD_DYLINKER 0x0eu
#define LC_ID_DYLINKER 0x0fu
#define LC_LOAD_WEAK_DYLIB 0x80000018u
#define LC_REEXPORT_DYLIB 0x8000001fu
#define LC_LAZY_LOAD_DYLIB 0x20u
#define LC_LOAD_UPWARD_DYLIB 0x80000023u
#define LC_RPATH 0x8000001cu
#define LC_DYLD_INFO 0x22u
#define LC_DYLD_INFO_ONLY 0x80000022u
#define LC_DYLD_EXPORTS_TRIE 0x80000033u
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
#define MAX_FIXUPS_BYTES (64u * 1024u * 1024u)
#define MAX_EXPORTS_BYTES (8u * 1024u * 1024u)
#define MAX_DYLIB_NAME_BYTES 255u
#define MAX_SYMBOL_NAME_BYTES 1024u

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

typedef struct {
    segment_info segments[MAX_SEGMENTS];
    size_t segment_count;
    uint64_t entryoff;
    uint32_t platform;
    uint32_t file_type;
    char dependency[MAX_DYLIB_NAME_BYTES + 1u];
    char install_name[MAX_DYLIB_NAME_BYTES + 1u];
    char run_path[MAX_DYLIB_NAME_BYTES + 1u];
    uint64_t fixups_offset;
    uint32_t fixups_size;
    uint64_t exports_offset;
    uint32_t exports_size;
} image_info;

typedef struct {
    uint8_t *memory;
    size_t span;
    uint64_t base;
    uint64_t end;
    uint64_t entry_vmaddr;
} mapped_image;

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

static int copy_command_name(const uint8_t *cmd, uint32_t command_size,
                             char out[MAX_DYLIB_NAME_BYTES + 1u]) {
    if (command_size < 24u)
        return -1;
    uint32_t name_offset = rd32(cmd + 8);
    if (name_offset < 24u || name_offset >= command_size)
        return -1;
    size_t available = command_size - name_offset;
    const uint8_t *name = cmd + name_offset;
    const uint8_t *end = memchr(name, 0, available);
    if (!end || end == name || (size_t)(end - name) > MAX_DYLIB_NAME_BYTES)
        return -1;
    size_t length = (size_t)(end - name);
    memcpy(out, name, length);
    out[length] = '\0';
    return 0;
}

static int copy_rpath(const uint8_t *cmd, uint32_t command_size,
                      char out[MAX_DYLIB_NAME_BYTES + 1u]) {
    if (command_size < 12u)
        return -1;
    uint32_t path_offset = rd32(cmd + 8);
    if (path_offset < 12u || path_offset >= command_size)
        return -1;
    size_t available = command_size - path_offset;
    const uint8_t *path = cmd + path_offset;
    const uint8_t *end = memchr(path, 0, available);
    if (!end || end == path || (size_t)(end - path) > MAX_DYLIB_NAME_BYTES)
        return -1;
    size_t length = (size_t)(end - path);
    memcpy(out, path, length);
    out[length] = '\0';
    return 0;
}

static int parse_image(const uint8_t *image, size_t length, uint32_t expected_type,
                       image_info *info, const char **reason_out) {
    memset(info, 0, sizeof(*info));
    segment_info *segments = info->segments;
    if (length < 32 || rd32(image) != MH_MAGIC_64) {
        *reason_out = "expected little-endian 64-bit Mach-O";
        return -1;
    }
    if (rd32(image + 4) != CPU_TYPE_ARM64 || rd32(image + 8) != 0) {
        *reason_out = "only CPU_TYPE_ARM64 / CPU_SUBTYPE_ARM64_ALL is supported";
        return -1;
    }
    if (rd32(image + 12) != expected_type ||
        (expected_type != MH_EXECUTE && expected_type != MH_DYLIB)) {
        *reason_out = "unexpected Mach-O file type";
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
    unsigned dependency_count = 0;
    unsigned install_name_count = 0;
    unsigned rpath_count = 0;
    unsigned fixups_count = 0;
    unsigned exports_count = 0;
    unsigned platform_count = 0;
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
            for (size_t prior = 0; prior + 1u < segment_count; prior++) {
                if (strcmp(segments[prior].name, segment->name) == 0) {
                    *reason_out = "duplicate Mach-O segment names are refused";
                    return -1;
                }
            }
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
            if (expected_type != MH_EXECUTE || command_size < 24 || main_count++) {
                *reason_out = "truncated or duplicate LC_MAIN command";
                return -1;
            }
            entryoff = rd64(cmd + 8);
        } else if (command == LC_LOAD_DYLIB) {
            if (expected_type != MH_EXECUTE || dependency_count++ ||
                copy_command_name(cmd, command_size, info->dependency) != 0) {
                *reason_out = "only one bounded regular dylib dependency is supported";
                return -1;
            }
        } else if (command == LC_RPATH) {
            if (expected_type != MH_EXECUTE || rpath_count++ ||
                copy_rpath(cmd, command_size, info->run_path) != 0 ||
                strcmp(info->run_path, "@executable_path/Frameworks") != 0) {
                *reason_out = "only the exact bundled @executable_path/Frameworks run path is supported";
                return -1;
            }
        } else if (command == LC_ID_DYLIB) {
            if (expected_type != MH_DYLIB || install_name_count++ ||
                copy_command_name(cmd, command_size, info->install_name) != 0) {
                *reason_out = "dylib must have one valid LC_ID_DYLIB install name";
                return -1;
            }
        } else if (command == LC_DYLD_EXPORTS_TRIE) {
            if (expected_type != MH_DYLIB || command_size < 16 || exports_count++) {
                *reason_out = "only one bounded dylib export trie is supported";
                return -1;
            }
            info->exports_offset = rd32(cmd + 8);
            info->exports_size = rd32(cmd + 12);
            if (info->exports_size == 0 || info->exports_size > MAX_EXPORTS_BYTES ||
                !range_inside(info->exports_offset, info->exports_size, length)) {
                *reason_out = "dylib export trie is empty, oversized, or outside the file";
                return -1;
            }
        } else if (command == LC_BUILD_VERSION) {
            if (command_size < 24 || platform_count++) {
                *reason_out = "truncated or duplicate platform command";
                return -1;
            }
            platform = rd32(cmd + 8);
        } else if (command == LC_VERSION_MIN_IPHONEOS) {
            if (command_size < 16 || platform_count++) {
                *reason_out = "truncated or duplicate platform command";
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
            if (command_size < 16 || fixups_count++) {
                *reason_out = "truncated LC_DYLD_CHAINED_FIXUPS command";
                return -1;
            }
            info->fixups_offset = rd32(cmd + 8);
            info->fixups_size = rd32(cmd + 12);
            if (info->fixups_size > MAX_FIXUPS_BYTES ||
                (info->fixups_size != 0 &&
                 !range_inside(info->fixups_offset, info->fixups_size, length))) {
                *reason_out = "chained-fixups blob is oversized or outside the file";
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
        } else {
            *reason_out = "unknown Mach-O load commands are refused";
            return -1;
        }
        command_at += command_size;
    }
    if (command_at != command_end || segment_count == 0 ||
        (expected_type == MH_EXECUTE && (main_count != 1 || install_name_count != 0 ||
                                         exports_count != 0 ||
                                         (dependency_count == 1 && rpath_count != 1) ||
                                         (dependency_count == 0 && rpath_count != 0))) ||
        (expected_type == MH_DYLIB && (main_count != 0 || dependency_count != 0 ||
                                       install_name_count != 1 || exports_count != 1 ||
                                       info->fixups_size != 0))) {
        *reason_out = "image does not match the bounded executable/dylib command set";
        return -1;
    }
    if (platform != 2) {
        *reason_out = "only device iOS Mach-O images (not simulator/macOS) are supported";
        return -1;
    }

    uint64_t entry_end = 0;
    int entry_found = expected_type == MH_DYLIB;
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
        if (expected_type == MH_EXECUTE && entryoff >= segment->fileoff &&
            entryoff < segment_file_end) {
            if ((segment->initprot & VM_PROT_EXECUTE) == 0 ||
                strcmp(segment->name, "__TEXT") != 0 || segment->filesize < 4u ||
                entryoff - segment->fileoff > segment->filesize - 4u ||
                ((segment->vmaddr + (entryoff - segment->fileoff)) & 3u) != 0) {
                *reason_out = "LC_MAIN must point to an aligned, file-backed __TEXT instruction";
                return -1;
            }
            entry_found = 1;
        }
    }
    if (!entry_found || (expected_type == MH_EXECUTE &&
        (add_overflow_u64(entryoff, 4, &entry_end) || entry_end > length))) {
        *reason_out = "LC_MAIN does not map to file-backed executable code";
        return -1;
    }

    info->segment_count = segment_count;
    info->entryoff = entryoff;
    info->platform = platform;
    info->file_type = expected_type;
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

static int map_image(const uint8_t *file, image_info *info, mapped_image *mapped) {
    memset(mapped, 0, sizeof(*mapped));
    long page_size_long = sysconf(_SC_PAGESIZE);
    if (page_size_long <= 0 ||
        ((unsigned long)page_size_long & ((unsigned long)page_size_long - 1u)) != 0)
        return fail("invalid host page size");
    uint64_t page_size = (uint64_t)page_size_long;
    uint64_t base = UINT64_MAX, end = 0;
    for (size_t i = 0; i < info->segment_count; i++) {
        segment_info *segment = &info->segments[i];
        if (!segment->should_map)
            continue;
        uint64_t segment_end;
        if ((segment->vmaddr % page_size) != 0 || (segment->vmsize % page_size) != 0 ||
            add_overflow_u64(segment->vmaddr, segment->vmsize, &segment_end))
            return fail("segment VM range is not host-page aligned or overflows");
        if (segment->vmaddr < base) base = segment->vmaddr;
        if (segment_end > end) end = segment_end;
        for (size_t j = 0; j < i; j++) {
            segment_info *prior = &info->segments[j];
            if (prior->should_map && segment->vmaddr < prior->vmaddr + prior->vmsize &&
                prior->vmaddr < segment_end)
                return fail("overlapping Mach-O segment VM ranges are refused");
        }
    }
    if (base == UINT64_MAX || end <= base || end - base > MAX_IMAGE_SPAN || base < page_size)
        return fail("Mach-O mapped image span is empty, too large, or unsafe");
    int has_text_base = 0;
    for (size_t i = 0; i < info->segment_count; i++) {
        const segment_info *segment = &info->segments[i];
        if (segment->should_map && strcmp(segment->name, "__TEXT") == 0 &&
            segment->vmaddr == base)
            has_text_base = 1;
    }
    if (!has_text_base)
        return fail("the lowest mapped Mach-O address must be its __TEXT image base");
    uint64_t span64 = end - base;
    if (span64 > SIZE_MAX)
        return fail("Mach-O mapped image span exceeds host address space");
    size_t span = (size_t)span64;
    void *memory = mmap((void *)(uintptr_t)base, span, PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (memory == MAP_FAILED || (uint64_t)(uintptr_t)memory != base) {
        if (memory != MAP_FAILED)
            munmap(memory, span);
        return fail("preferred Mach-O VM addresses are unavailable; sliding needs dyld fixups");
    }
    for (size_t i = 0; i < info->segment_count; i++) {
        segment_info *segment = &info->segments[i];
        if (!segment->should_map)
            continue;
        uint8_t *destination = (uint8_t *)memory + (size_t)(segment->vmaddr - base);
        if (mprotect(destination, (size_t)segment->vmsize, PROT_READ | PROT_WRITE) != 0) {
            munmap(memory, span);
            return fail("could not prepare a segment for initial copying");
        }
        if (segment->filesize != 0)
            memcpy(destination, file + segment->fileoff, (size_t)segment->filesize);
        segment->map_offset = (size_t)(segment->vmaddr - base);
    }
    uint64_t entry_vmaddr = 0;
    if (info->file_type == MH_EXECUTE) {
        int found = 0;
        for (size_t i = 0; i < info->segment_count; i++) {
            segment_info *segment = &info->segments[i];
            uint64_t file_end = segment->fileoff + segment->filesize;
            if (segment->should_map && info->entryoff >= segment->fileoff &&
                info->entryoff < file_end) {
                entry_vmaddr = segment->vmaddr + (info->entryoff - segment->fileoff);
                found = 1;
                break;
            }
        }
        if (!found) {
            munmap(memory, span);
            return fail("validated LC_MAIN did not resolve inside the mapped image");
        }
    }
    for (size_t i = 0; i < info->segment_count; i++) {
        segment_info *segment = &info->segments[i];
        if (segment->should_map &&
            mprotect((uint8_t *)memory + segment->map_offset,
                     (size_t)segment->vmsize, host_protection(segment->initprot)) != 0) {
            munmap(memory, span);
            return fail("could not apply final per-segment protections");
        }
    }
    mapped->memory = (uint8_t *)memory;
    mapped->span = span;
    mapped->base = base;
    mapped->end = end;
    mapped->entry_vmaddr = entry_vmaddr;
    return 0;
}

static int read_uleb(const uint8_t *data, size_t size, size_t *cursor, uint64_t *value) {
    uint64_t result = 0;
    unsigned shift = 0;
    for (unsigned index = 0; index < 10; index++) {
        if (*cursor >= size)
            return -1;
        uint8_t byte = data[(*cursor)++];
        uint64_t payload = byte & 0x7fu;
        if (shift == 63u && payload > 1u)
            return -1;
        result |= payload << shift;
        if ((byte & 0x80u) == 0) {
            if (index != 0 && payload == 0)
                return -1;
            *value = result;
            return 0;
        }
        shift += 7u;
    }
    return -1;
}

static int export_node(const uint8_t *trie, size_t trie_size, size_t node_offset,
                       const char *symbol, size_t symbol_size, size_t matched,
                       size_t ancestors[128], size_t depth, uint64_t *address) {
    if (depth >= 128u || node_offset >= trie_size)
        return -1;
    for (size_t i = 0; i < depth; i++) {
        if (ancestors[i] == node_offset)
            return -1;
    }
    ancestors[depth] = node_offset;
    size_t cursor = node_offset;
    uint64_t terminal_size64;
    if (read_uleb(trie, trie_size, &cursor, &terminal_size64) != 0 ||
        terminal_size64 > trie_size - cursor)
        return -1;
    size_t terminal_end = cursor + (size_t)terminal_size64;
    if (matched == symbol_size && terminal_size64 != 0) {
        uint64_t flags, value;
        if (read_uleb(trie, terminal_end, &cursor, &flags) != 0 || flags != 0 ||
            read_uleb(trie, terminal_end, &cursor, &value) != 0 || cursor != terminal_end)
            return -1;
        *address = value;
        return 1;
    }
    cursor = terminal_end;
    if (cursor >= trie_size)
        return -1;
    uint8_t child_count = trie[cursor++];
    int found = 0;
    uint64_t found_address = 0;
    for (unsigned child = 0; child < child_count; child++) {
        const uint8_t *edge = trie + cursor;
        const uint8_t *edge_end = memchr(edge, 0, trie_size - cursor);
        if (!edge_end || edge_end == edge)
            return -1;
        size_t edge_size = (size_t)(edge_end - edge);
        if (edge_size > MAX_SYMBOL_NAME_BYTES)
            return -1;
        cursor += edge_size + 1u;
        uint64_t child_offset64;
        if (read_uleb(trie, trie_size, &cursor, &child_offset64) != 0 ||
            child_offset64 >= trie_size)
            return -1;
        if (matched <= symbol_size && edge_size <= symbol_size - matched &&
            memcmp(edge, symbol + matched, edge_size) == 0) {
            uint64_t candidate = 0;
            int status = export_node(trie, trie_size, (size_t)child_offset64,
                                     symbol, symbol_size, matched + edge_size,
                                     ancestors, depth + 1u, &candidate);
            if (status < 0 || found)
                return -1;
            if (status > 0) {
                found = 1;
                found_address = candidate;
            }
        }
    }
    if (found)
        *address = found_address;
    return found;
}

static int find_export(const uint8_t *trie, size_t trie_size, const char *symbol,
                       uint64_t *address) {
    size_t symbol_size = strlen(symbol);
    if (symbol_size == 0 || symbol_size > MAX_SYMBOL_NAME_BYTES)
        return -1;
    size_t ancestors[128];
    return export_node(trie, trie_size, 0, symbol, symbol_size, 0,
                       ancestors, 0, address) == 1 ? 0 : -1;
}

static int range_in_linkedit(const image_info *info, uint64_t offset, uint64_t size) {
    for (size_t i = 0; i < info->segment_count; i++) {
        const segment_info *segment = &info->segments[i];
        if (strcmp(segment->name, "__LINKEDIT") == 0 &&
            offset >= segment->fileoff && offset - segment->fileoff <= segment->filesize &&
            size <= segment->filesize - (offset - segment->fileoff))
            return 1;
    }
    return 0;
}

static int apply_supported_chained_bind(const uint8_t *main_file, size_t main_length,
                                        const uint8_t *dylib_file, size_t dylib_length,
                                        const image_info *main_info,
                                        const image_info *dylib_info,
                                        const mapped_image *main_map,
                                        const mapped_image *dylib_map) {
    if (main_info->fixups_size < 28u || main_info->dependency[0] == '\0' ||
        strcmp(main_info->dependency, dylib_info->install_name) != 0 ||
        !range_in_linkedit(main_info, main_info->fixups_offset, main_info->fixups_size) ||
        !range_in_linkedit(dylib_info, dylib_info->exports_offset, dylib_info->exports_size))
        return fail("the single embedded dylib and its fixup/export metadata do not match");
    if (!range_inside(main_info->fixups_offset, main_info->fixups_size, main_length) ||
        !range_inside(dylib_info->exports_offset, dylib_info->exports_size, dylib_length))
        return fail("fixup or export metadata is outside its image");

    const uint8_t *blob = main_file + main_info->fixups_offset;
    size_t blob_size = main_info->fixups_size;
    uint32_t version = rd32(blob);
    uint32_t starts_offset = rd32(blob + 4);
    uint32_t imports_offset = rd32(blob + 8);
    uint32_t symbols_offset = rd32(blob + 12);
    uint32_t imports_count = rd32(blob + 16);
    uint32_t imports_format = rd32(blob + 20);
    uint32_t symbols_format = rd32(blob + 24);
    if (version != 0 || imports_count != 1 || imports_format != 1 || symbols_format != 0 ||
        starts_offset < 28u || imports_offset < 28u || symbols_offset < 28u ||
        !range_inside(starts_offset, 4u, blob_size) ||
        !range_inside(imports_offset, 4u, blob_size) || symbols_offset >= blob_size ||
        imports_offset + 4u > symbols_offset)
        return fail("only one version-0 format-6/format-1 chained bind is supported");

    uint32_t starts_segment_count = rd32(blob + starts_offset);
    if (starts_segment_count != main_info->segment_count || starts_segment_count > MAX_SEGMENTS)
        return fail("chained starts table does not match the executable segment table");
    uint64_t starts_table_size = 4u + (uint64_t)starts_segment_count * 4u;
    if (!range_inside(starts_offset, starts_table_size, blob_size) ||
        (uint64_t)starts_offset + starts_table_size > imports_offset)
        return fail("chained starts-in-image table is truncated");

    size_t data_index = SIZE_MAX;
    size_t record_count = 0;
    uint32_t record_offset = 0;
    for (size_t i = 0; i < main_info->segment_count; i++) {
        uint32_t relative = rd32(blob + starts_offset + 4u + i * 4u);
        if (relative == 0)
            continue;
        if (strcmp(main_info->segments[i].name, "__DATA") != 0)
            return fail("chained binds are supported only in one __DATA segment");
        data_index = i;
        record_offset = relative;
        record_count++;
    }
    if (record_count != 1 || data_index == SIZE_MAX || record_offset < starts_table_size ||
        !range_inside((uint64_t)starts_offset + record_offset, 24u, blob_size))
        return fail("chained metadata must describe exactly one __DATA page");

    size_t record_at = (size_t)starts_offset + record_offset;
    uint32_t record_size = rd32(blob + record_at);
    uint16_t page_size = (uint16_t)(blob[record_at + 4] | ((uint16_t)blob[record_at + 5] << 8));
    uint16_t pointer_format = (uint16_t)(blob[record_at + 6] | ((uint16_t)blob[record_at + 7] << 8));
    uint64_t segment_offset = rd64(blob + record_at + 8);
    uint32_t max_valid_pointer = rd32(blob + record_at + 16);
    uint16_t page_count = (uint16_t)(blob[record_at + 20] | ((uint16_t)blob[record_at + 21] << 8));
    uint16_t page_start = (uint16_t)(blob[record_at + 22] | ((uint16_t)blob[record_at + 23] << 8));
    const segment_info *data_segment = &main_info->segments[data_index];
    if (record_size != 24u || !range_inside(record_at, record_size, blob_size) ||
        (uint64_t)record_at + record_size > imports_offset ||
        (page_size != 0x1000u && page_size != 0x4000u) || pointer_format != 6u ||
        max_valid_pointer != 0 || page_count != 1 || page_start == 0xffffu ||
        page_size > data_segment->vmsize || page_start >= page_size || (page_start & 7u) != 0 ||
        segment_offset != data_segment->vmaddr - main_map->base ||
        (data_segment->initprot & VM_PROT_WRITE) == 0 ||
        (uint64_t)page_start + 8u > data_segment->filesize)
        return fail("unsupported or inconsistent __DATA chained-start record");

    uint32_t import_word = rd32(blob + imports_offset);
    int import_ordinal = (int)(import_word & 0xffu);
    if (import_ordinal > 127)
        import_ordinal -= 256;
    uint32_t import_name_offset = import_word >> 9;
    if (import_ordinal != 1 || ((import_word >> 8) & 1u) != 0 ||
        import_name_offset >= blob_size - symbols_offset)
        return fail("only a strong import from dependency ordinal 1 is supported");
    size_t symbol_at = (size_t)symbols_offset + import_name_offset;
    const uint8_t *symbol_end = memchr(blob + symbol_at, 0, blob_size - symbol_at);
    if (!symbol_end || symbol_end == blob + symbol_at ||
        (size_t)(symbol_end - (blob + symbol_at)) > MAX_SYMBOL_NAME_BYTES)
        return fail("chained import symbol name is invalid or oversized");
    size_t symbol_length = (size_t)(symbol_end - (blob + symbol_at));
    char symbol[MAX_SYMBOL_NAME_BYTES + 1u];
    memcpy(symbol, blob + symbol_at, symbol_length);
    symbol[symbol_length] = '\0';

    uint8_t *slot = main_map->memory + data_segment->map_offset + page_start;
    uint64_t pointer = rd64(slot);
    uint32_t import_index = (uint32_t)(pointer & 0x00ffffffu);
    uint32_t pointer_addend = (uint32_t)((pointer >> 24) & 0xffu);
    uint32_t pointer_reserved = (uint32_t)((pointer >> 32) & 0x7ffffu);
    uint32_t next_delta = (uint32_t)((pointer >> 51) & 0xfffu);
    if ((pointer >> 63) != 1u || import_index != 0 || pointer_addend != 0 ||
        pointer_reserved != 0 || next_delta != 0)
        return fail("only one zero-addend chained bind pointer is supported");

    const uint8_t *exports = dylib_file + dylib_info->exports_offset;
    uint64_t export_offset;
    if (find_export(exports, dylib_info->exports_size, symbol, &export_offset) != 0 ||
        export_offset >= dylib_map->span || export_offset > UINT64_MAX - dylib_map->base)
        return fail("the ordinal-1 dylib does not export the imported regular symbol");
    /* Regular export-trie values are offsets from the loaded image header. */
    uint64_t resolved_address = dylib_map->base + export_offset;
    int executable_export = 0;
    for (size_t i = 0; i < dylib_info->segment_count; i++) {
        const segment_info *segment = &dylib_info->segments[i];
        uint64_t segment_offset_in_image = segment->vmaddr - dylib_map->base;
        if (segment->should_map && segment->filesize >= 4u &&
            (segment->initprot & VM_PROT_EXECUTE) != 0 &&
            export_offset >= segment_offset_in_image &&
            export_offset - segment_offset_in_image <= segment->filesize - 4u) {
            executable_export = 1;
            break;
        }
    }
    if (!executable_export)
        return fail("resolved export does not point into executable dylib code");

    uint8_t *data_page = main_map->memory + data_segment->map_offset;
    if (mprotect(data_page, (size_t)data_segment->vmsize, PROT_READ | PROT_WRITE) != 0)
        return fail("could not make the __DATA segment writable for chained binding");
    memcpy(slot, &resolved_address, sizeof(resolved_address));
    if (mprotect(data_page, (size_t)data_segment->vmsize,
                 host_protection(data_segment->initprot)) != 0)
        return fail("could not restore __DATA protections after chained binding");
    return 0;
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

static int install_app_seccomp(void) {
#if defined(OPEN_MINIS_QEMU_FIXTURE_ONLY)
    /* Test-only build for generated fixtures under user-mode QEMU; never production. */
    return 0;
#else
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_write, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit_group, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigreturn, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    };
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
#endif
}
#endif

#if defined(__linux__) && defined(__aarch64__) && !defined(OPEN_MINIS_QEMU_FIXTURE_ONLY)
static int verify_resource_limits(void) {
    const struct {
        int resource_id;
        rlim_t expected;
    } limits[] = {
        {RLIMIT_CORE, 0},
        {RLIMIT_CPU, 3},
        {RLIMIT_AS, 768ull * 1024ull * 1024ull},
        {RLIMIT_DATA, 768ull * 1024ull * 1024ull},
        {RLIMIT_FSIZE, 64ull * 1024ull},
        {RLIMIT_NOFILE, 32},
        {RLIMIT_STACK, 16ull * 1024ull * 1024ull},
        {RLIMIT_NPROC, 8},
        {RLIMIT_MEMLOCK, 0},
    };
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        struct rlimit current;
        if (getrlimit(limits[i].resource_id, &current) != 0 ||
            current.rlim_cur != limits[i].expected || current.rlim_max != limits[i].expected)
            return fail("production helper requires the configured hard and soft resource limits");
    }
    return 0;
}

static int verify_no_capabilities(void) {
    struct __user_cap_header_struct header = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3] = {{0}};
    if (syscall(SYS_capget, &header, data) != 0)
        return fail("production helper could not verify its Linux capability sets");
    for (size_t i = 0; i < _LINUX_CAPABILITY_U32S_3; i++) {
        if (data[i].effective != 0 || data[i].permitted != 0 || data[i].inheritable != 0)
            return fail("production helper requires empty Linux capability sets");
    }
    return 0;
}

static int verify_launcher_socket(int fd) {
    int socket_type = 0;
    socklen_t socket_type_size = sizeof(socket_type);
    struct ucred peer;
    socklen_t peer_size = sizeof(peer);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &socket_type, &socket_type_size) != 0 ||
        socket_type != SOCK_SEQPACKET ||
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0 || peer.uid != 0)
        return fail("production helper requires an inherited root-supervisor launch socket");
    if (close(fd) != 0)
        return fail("could not close the supervisor socket before app entry");
    return 0;
}

static int verify_jail_root(int jail_root_fd, int has_dylib) {
    struct stat expected_root, actual_root, helper, image, dylib;
    if (fstat(jail_root_fd, &expected_root) != 0 || !S_ISDIR(expected_root.st_mode) ||
        stat("/", &actual_root) != 0 || expected_root.st_dev != actual_root.st_dev ||
        expected_root.st_ino != actual_root.st_ino || expected_root.st_uid != 0 ||
        (expected_root.st_mode & 0777) != 0555)
        return fail("production helper requires the exact read-only jail root opened by its supervisor");
    if (lstat("/app_macho_exec", &helper) != 0 || !S_ISREG(helper.st_mode) ||
        helper.st_uid != getuid() || helper.st_gid != getgid() ||
        (helper.st_mode & 0777) != 0500 ||
        lstat("/app.macho", &image) != 0 || !S_ISREG(image.st_mode) ||
        image.st_uid != getuid() || image.st_gid != getgid() ||
        (image.st_mode & 0777) != 0400)
        return fail("production helper requires only its read-only runner and app image in the jail");
    if (has_dylib &&
        (lstat("/embedded.dylib", &dylib) != 0 || !S_ISREG(dylib.st_mode) ||
         dylib.st_uid != getuid() || dylib.st_gid != getgid() ||
         (dylib.st_mode & 0777) != 0400))
        return fail("production helper requires the optional dylib as a read-only jail file");

    DIR *root = opendir("/");
    if (!root)
        return fail("could not inspect the production jail root");
    int saw_helper = 0, saw_image = 0, saw_dylib = 0, invalid_entry = 0;
    struct dirent *entry;
    while ((entry = readdir(root)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        if (strcmp(entry->d_name, "app_macho_exec") == 0)
            saw_helper++;
        else if (strcmp(entry->d_name, "app.macho") == 0)
            saw_image++;
        else if (has_dylib && strcmp(entry->d_name, "embedded.dylib") == 0)
            saw_dylib++;
        else
            invalid_entry = 1;
    }
    int close_result = closedir(root);
    if (invalid_entry || saw_helper != 1 || saw_image != 1 ||
        saw_dylib != (has_dylib ? 1 : 0) || close_result != 0)
        return fail("production jail root must contain only the expected runner and image set");
    if (close(jail_root_fd) != 0)
        return fail("could not close the verified jail-root descriptor");
    return 0;
}

static int verify_production_sandbox(int launch_fd, int jail_root_fd, int has_dylib) {
    if (getuid() == 0 || geteuid() == 0 || getuid() != geteuid() ||
        getgid() != getegid() || getgroups(0, NULL) != 0)
        return fail("production helper requires a dropped, single-identity sandbox account");
    if (verify_no_capabilities() != 0)
        return 1;
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return fail("production helper requires PR_SET_NO_NEW_PRIVS from its sandbox launcher");
    int parent_death_signal = 0;
    if (prctl(PR_GET_PDEATHSIG, &parent_death_signal, 0, 0, 0) != 0 ||
        parent_death_signal != SIGKILL)
        return fail("production helper requires the sandbox parent-death signal");
    if (verify_resource_limits() != 0)
        return 1;
    if (verify_launcher_socket(launch_fd) != 0)
        return 1;
    return verify_jail_root(jail_root_fd, has_dylib);
}
#endif

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--sandbox-policy-version") == 0) {
        puts(SANDBOX_POLICY_MARKER);
        return 0;
    }
#if defined(__linux__) && defined(__aarch64__) && !defined(OPEN_MINIS_QEMU_FIXTURE_ONLY)
    if (argc != 6 && argc != 7) {
#else
    if (argc != 4 && argc != 5) {
#endif
        fprintf(stderr, "usage: %s <thin-ios-arm64-macho> <app-name> <result-fd> [embedded-dylib] [launcher-socket-fd jail-root-fd]\n", argv[0]);
        return 2;
    }
    int has_dylib = 0;
    const char *dylib_path = NULL;
#if defined(__linux__) && defined(__aarch64__) && !defined(OPEN_MINIS_QEMU_FIXTURE_ONLY)
    has_dylib = argc == 7;
    if (has_dylib) {
        if (strcmp(argv[4], "/embedded.dylib") != 0)
            return fail("production dylib input must use the fixed read-only jail path");
        dylib_path = argv[4];
    }
    int launch_fd_index = has_dylib ? 5 : 4;
    int jail_fd_index = has_dylib ? 6 : 5;
#else
    has_dylib = argc == 5;
    if (has_dylib)
        dylib_path = argv[4];
#endif
    char *fd_end = NULL;
    errno = 0;
    long result_fd_value = strtol(argv[3], &fd_end, 10);
    if (errno != 0 || !fd_end || *fd_end != '\0' || result_fd_value < 3 || result_fd_value > INT_MAX)
        return fail("invalid app-result file descriptor");
#if defined(__linux__) && defined(__aarch64__) && !defined(OPEN_MINIS_QEMU_FIXTURE_ONLY)
    char *launch_fd_end = NULL;
    errno = 0;
    long launch_fd_value = strtol(argv[launch_fd_index], &launch_fd_end, 10);
    if (errno != 0 || !launch_fd_end || *launch_fd_end != '\0' ||
        launch_fd_value < 3 || launch_fd_value > INT_MAX || launch_fd_value == result_fd_value)
        return fail("invalid sandbox launcher socket descriptor");
    char *jail_fd_end = NULL;
    errno = 0;
    long jail_root_fd_value = strtol(argv[jail_fd_index], &jail_fd_end, 10);
    if (errno != 0 || !jail_fd_end || *jail_fd_end != '\0' ||
        jail_root_fd_value < 3 || jail_root_fd_value > INT_MAX ||
        jail_root_fd_value == result_fd_value || jail_root_fd_value == launch_fd_value)
        return fail("invalid sandbox jail-root descriptor");
    if (verify_production_sandbox((int)launch_fd_value, (int)jail_root_fd_value,
                                  has_dylib) != 0)
        return 1;
#endif
    uint8_t *image = NULL, *dylib_image = NULL;
    size_t length = 0, dylib_length = 0;
    if (load_file(argv[1], &image, &length) != 0)
        return fail("could not read input or file exceeds 512 MiB");

    image_info main_info;
    image_info dylib_info;
    const char *reason = NULL;
    if (parse_image(image, length, MH_EXECUTE, &main_info, &reason) != 0) {
        free(image);
        return fail(reason ? reason : "Mach-O executable validation failed");
    }
    if ((main_info.dependency[0] != '\0') != (has_dylib != 0)) {
        free(image);
        return fail("the supplied image set does not exactly match the executable dependency list");
    }
    if (has_dylib) {
        if (!dylib_path || load_file(dylib_path, &dylib_image, &dylib_length) != 0) {
            free(image);
            return fail("could not read the single embedded dylib");
        }
        reason = NULL;
        if (parse_image(dylib_image, dylib_length, MH_DYLIB, &dylib_info, &reason) != 0) {
            free(dylib_image);
            free(image);
            return fail(reason ? reason : "Mach-O dylib validation failed");
        }
    } else {
        memset(&dylib_info, 0, sizeof(dylib_info));
        if (main_info.fixups_size != 0) {
            free(image);
            return fail("chained fixups require the one explicitly supplied embedded dylib");
        }
    }

#if defined(__linux__) && defined(__aarch64__)
    mapped_image main_map;
    mapped_image dylib_map;
    memset(&dylib_map, 0, sizeof(dylib_map));
    if (map_image(image, &main_info, &main_map) != 0) {
        free(dylib_image);
        free(image);
        return 1;
    }
    if (has_dylib && map_image(dylib_image, &dylib_info, &dylib_map) != 0) {
        munmap(main_map.memory, main_map.span);
        free(dylib_image);
        free(image);
        return 1;
    }
    if (has_dylib && apply_supported_chained_bind(
            image, length, dylib_image, dylib_length, &main_info, &dylib_info,
            &main_map, &dylib_map) != 0) {
        if (dylib_map.memory)
            munmap(dylib_map.memory, dylib_map.span);
        munmap(main_map.memory, main_map.span);
        free(dylib_image);
        free(image);
        return 1;
    }

    typedef int (*app_main_fn)(int, char **, char **, char **);
    char *app_argv[2] = {(char *)argv[2], NULL};
    char *app_envp[1] = {NULL};
    char *app_apple[1] = {NULL};
    uint8_t *entry = main_map.memory + (size_t)(main_map.entry_vmaddr - main_map.base);
    for (size_t i = 0; i < main_info.segment_count; i++) {
        segment_info *segment = &main_info.segments[i];
        if (segment->should_map && (segment->initprot & VM_PROT_EXECUTE) != 0)
            __builtin___clear_cache((char *)main_map.memory + segment->map_offset,
                                    (char *)main_map.memory + segment->map_offset +
                                    (size_t)segment->vmsize);
    }
    for (size_t i = 0; i < dylib_info.segment_count; i++) {
        segment_info *segment = &dylib_info.segments[i];
        if (segment->should_map && (segment->initprot & VM_PROT_EXECUTE) != 0)
            __builtin___clear_cache((char *)dylib_map.memory + segment->map_offset,
                                    (char *)dylib_map.memory + segment->map_offset +
                                    (size_t)segment->vmsize);
    }
    free(dylib_image);
    free(image);
    if (install_app_seccomp() != 0) {
        if (dylib_map.memory)
            munmap(dylib_map.memory, dylib_map.span);
        munmap(main_map.memory, main_map.span);
        return fail("could not install the deny-by-default app seccomp policy");
    }
    int result = ((app_main_fn)entry)(1, app_argv, app_envp, app_apple);
    if (write_result_line((int)result_fd_value, result) != 0)
        return fail("could not write app result to the dedicated result channel");
    syscall(__NR_exit_group, 0);
    __builtin_unreachable();
#else
    free(dylib_image);
    free(image);
    fprintf(stderr, "app_macho_exec: validated iOS ARM64 image set, but execution requires Linux/AArch64\n");
    return 3;
#endif
}

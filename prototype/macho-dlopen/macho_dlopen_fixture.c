/*
 * Isolated test-only Mach-O dlopen/dlsym prototype.
 *
 * This translation unit reuses the bounded Mach-O parser/mapper from the smoke
 * helper, but provides its own tiny fixture runtime. It never calls Linux
 * dlopen/dlsym, is not linked into app_macho_exec, and is not a production
 * launch path. Only the generated app + one exact bundle-relative dylib layout
 * is accepted.
 */
#define main unused_app_macho_exec_main
#include "../macho-smoke/app_macho_exec.c"
#undef main

#if !defined(__linux__) || !defined(__aarch64__)
#error "This test-only runtime must be built for Linux/AArch64 (normally via QEMU)"
#endif

#include <fcntl.h>
#include <sys/stat.h>

#define TEST_MAIN_BASE 0x100000000ull
#define TEST_DYLIB_BASE 0x200000000ull
#define TEST_PAGE_BYTES 0x4000ull
#define TEST_APP_ENTRY 0x200ull
#define TEST_APP_PATH_OFFSET 0x600ull
#define TEST_APP_SYMBOL_OFFSET 0x640ull
#define TEST_DYLIB_ANSWER_OFFSET 0x400ull
#define TEST_DYLIB_PATH "Frameworks/libAnswer.dylib"
#define TEST_DYLIB_INSTALL_NAME "@rpath/libAnswer.dylib"
#define TEST_DYLIB_SYMBOL "_fixture_answer"
#define TEST_RTLD_NOW 2
#define TEST_HANDLE_MAGIC 0x4d4143484f48444cull
#define TEST_MAX_TRIE_NODES 8192u
#define TEST_MAX_TRIE_DEPTH 128u
#define TEST_MAX_BUNDLE_ROOT 4096u

struct macho_test_api {
    void *(*open_fn)(const char *, int);
    void *(*symbol_fn)(void *, const char *);
};

typedef int (*fixture_entry_fn)(const struct macho_test_api *);
typedef int (*fixture_export_fn)(void);

struct controlled_handle {
    uint64_t magic;
    uint8_t *file;
    size_t file_size;
    image_info info;
    mapped_image mapped;
};

struct trie_validation {
    size_t visited[TEST_MAX_TRIE_NODES];
    size_t count;
};

static char bundle_root[TEST_MAX_BUNDLE_ROOT];
static struct controlled_handle singleton_handle;

static int set_bundle_root(const char *path) {
    if (!path || path[0] != '/')
        return -1;
    size_t length = strnlen(path, sizeof bundle_root);
    if (length == 0 || length >= sizeof bundle_root)
        return -1;
    memcpy(bundle_root, path, length + 1u);
    return 0;
}

static int read_exact_fd(int fd, uint8_t *buffer, size_t size) {
    size_t done = 0;
    while (done < size) {
        ssize_t count = read(fd, buffer + done, size - done);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        done += (size_t)count;
    }
    return 0;
}

static int load_exact_bundle_dylib(uint8_t **bytes_out, size_t *size_out) {
    int bundle_fd = -1, frameworks_fd = -1, dylib_fd = -1;
    struct stat status;
    uint8_t *bytes = NULL;
    int result = -1;

    bundle_fd = open(bundle_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (bundle_fd < 0)
        goto done;
    frameworks_fd = openat(bundle_fd, "Frameworks",
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (frameworks_fd < 0)
        goto done;
    dylib_fd = openat(frameworks_fd, "libAnswer.dylib",
                      O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (dylib_fd < 0 || fstat(dylib_fd, &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_size < 32 || (uint64_t)status.st_size > 16ull * 1024ull * 1024ull)
        goto done;

    bytes = (uint8_t *)malloc((size_t)status.st_size);
    if (!bytes || read_exact_fd(dylib_fd, bytes, (size_t)status.st_size) != 0)
        goto done;
    *bytes_out = bytes;
    *size_out = (size_t)status.st_size;
    bytes = NULL;
    result = 0;

done:
    free(bytes);
    if (dylib_fd >= 0) close(dylib_fd);
    if (frameworks_fd >= 0) close(frameworks_fd);
    if (bundle_fd >= 0) close(bundle_fd);
    return result;
}

static int audit_load_commands(const uint8_t *image, size_t length,
                               const image_info *info, int is_dylib) {
    if (length < 32)
        return -1;
    uint32_t command_count = rd32(image + 16);
    uint32_t command_bytes = rd32(image + 20);
    if (command_count > MAX_COMMANDS || command_bytes > MAX_COMMAND_BYTES ||
        !range_inside(32, command_bytes, length))
        return -1;

    unsigned segments = 0, platform = 0, main_count = 0, id_count = 0, exports = 0;
    size_t cursor = 32;
    size_t end = cursor + command_bytes;
    for (uint32_t i = 0; i < command_count; i++) {
        if (cursor > end || end - cursor < 8)
            return -1;
        uint32_t command = rd32(image + cursor);
        uint32_t command_size = rd32(image + cursor + 4);
        if (command_size < 8 || (command_size & 7u) != 0 || command_size > end - cursor)
            return -1;
        const uint8_t *cmd = image + cursor;

        if (command == LC_SEGMENT_64) {
            if (command_size != 72 || rd32(cmd + 64) != 0 || rd32(cmd + 68) != 0)
                return -1; /* No sections: no __mod_init_func or other constructors. */
            segments++;
        } else if (command == LC_BUILD_VERSION) {
            if (command_size != 24 || rd32(cmd + 8) != 2 || platform++)
                return -1;
        } else if (is_dylib && command == LC_ID_DYLIB) {
            if (id_count++ || strcmp(info->install_name, TEST_DYLIB_INSTALL_NAME) != 0)
                return -1;
        } else if (is_dylib && command == LC_DYLD_EXPORTS_TRIE) {
            if (command_size != 16 || exports++ ||
                !range_in_linkedit(info, info->exports_offset, info->exports_size))
                return -1;
        } else if (!is_dylib && command == LC_MAIN) {
            if (command_size != 24 || main_count++)
                return -1;
        } else {
            /* Fail closed: this also rejects all dependency/re-export commands,
             * LC_ROUTINES(_64), dyld fixups, dylinker commands, and unknown formats. */
            return -1;
        }
        cursor += command_size;
    }
    if (cursor != end || segments != (is_dylib ? 2u : 1u) || platform != 1u)
        return -1;
    if (is_dylib)
        return id_count == 1u && exports == 1u && main_count == 0u ? 0 : -1;
    return id_count == 0u && exports == 0u && main_count == 1u ? 0 : -1;
}

static int validate_trie_node(const uint8_t *trie, size_t trie_size, size_t node_offset,
                              size_t depth, size_t prefix_size,
                              struct trie_validation *state) {
    if (depth >= TEST_MAX_TRIE_DEPTH || node_offset >= trie_size ||
        prefix_size > MAX_SYMBOL_NAME_BYTES || state->count >= TEST_MAX_TRIE_NODES)
        return -1;
    for (size_t i = 0; i < state->count; i++) {
        /* Duplicate offsets reject both cycles and shared/ambiguous trie nodes. */
        if (state->visited[i] == node_offset)
            return -1;
    }
    state->visited[state->count++] = node_offset;

    size_t cursor = node_offset;
    uint64_t terminal_size64 = 0;
    if (read_uleb(trie, trie_size, &cursor, &terminal_size64) != 0 ||
        terminal_size64 > trie_size - cursor)
        return -1;
    size_t terminal_end = cursor + (size_t)terminal_size64;
    if (terminal_size64 != 0) {
        if (prefix_size == 0)
            return -1;
        uint64_t flags = 0, address = 0;
        if (read_uleb(trie, terminal_end, &cursor, &flags) != 0 || flags != 0 ||
            read_uleb(trie, terminal_end, &cursor, &address) != 0 || cursor != terminal_end)
            return -1; /* Only regular, non-re-export, non-resolver symbols. */
    }
    cursor = terminal_end;
    if (cursor >= trie_size)
        return -1;
    uint8_t child_count = trie[cursor++];
    for (unsigned i = 0; i < child_count; i++) {
        if (cursor >= trie_size)
            return -1;
        const uint8_t *edge = trie + cursor;
        const uint8_t *edge_end = memchr(edge, 0, trie_size - cursor);
        if (!edge_end || edge_end == edge)
            return -1;
        size_t edge_size = (size_t)(edge_end - edge);
        if (edge_size > MAX_SYMBOL_NAME_BYTES - prefix_size)
            return -1;
        cursor += edge_size + 1u;
        uint64_t child_offset = 0;
        if (read_uleb(trie, trie_size, &cursor, &child_offset) != 0 ||
            child_offset >= trie_size ||
            validate_trie_node(trie, trie_size, (size_t)child_offset,
                               depth + 1u, prefix_size + edge_size, state) != 0)
            return -1;
    }
    return 0;
}

static int validate_regular_export_trie(const uint8_t *image,
                                        const image_info *info) {
    if (info->exports_size == 0 || info->exports_size > MAX_EXPORTS_BYTES ||
        !range_in_linkedit(info, info->exports_offset, info->exports_size))
        return -1;
    struct trie_validation state = {0};
    return validate_trie_node(image + info->exports_offset, info->exports_size,
                               0, 0, 0, &state);
}

static int exact_dylib_layout(const image_info *info, size_t file_size) {
    if (info->segment_count != 2 || info->exports_offset != TEST_PAGE_BYTES ||
        (uint64_t)TEST_PAGE_BYTES + info->exports_size != file_size)
        return -1;
    const segment_info *text = &info->segments[0];
    const segment_info *linkedit = &info->segments[1];
    if (strcmp(text->name, "__TEXT") != 0 || text->vmaddr != TEST_DYLIB_BASE ||
        text->vmsize != TEST_PAGE_BYTES || text->fileoff != 0 ||
        text->filesize != TEST_PAGE_BYTES || text->maxprot != 7 || text->initprot != 5 ||
        strcmp(linkedit->name, "__LINKEDIT") != 0 ||
        linkedit->vmaddr != TEST_DYLIB_BASE + TEST_PAGE_BYTES ||
        linkedit->vmsize != TEST_PAGE_BYTES || linkedit->fileoff != TEST_PAGE_BYTES ||
        linkedit->filesize != info->exports_size || linkedit->maxprot != 1 ||
        linkedit->initprot != 1)
        return -1;
    return 0;
}

static void test_runtime_unload(void) {
    if (singleton_handle.mapped.memory)
        munmap(singleton_handle.mapped.memory, singleton_handle.mapped.span);
    free(singleton_handle.file);
    memset(&singleton_handle, 0, sizeof singleton_handle);
}

/* This is a test implementation of the Mach-O API surface, not Linux dlfcn. */
void *macho_dlopen(const char *path, int mode) {
    if (!path || strcmp(path, TEST_DYLIB_PATH) != 0 || mode != TEST_RTLD_NOW)
        return NULL;
    if (singleton_handle.magic == TEST_HANDLE_MAGIC)
        return &singleton_handle;

    uint8_t *file = NULL;
    size_t file_size = 0;
    if (load_exact_bundle_dylib(&file, &file_size) != 0)
        return NULL;

    image_info info;
    const char *reason = NULL;
    if (parse_image(file, file_size, MH_DYLIB, &info, &reason) != 0 ||
        audit_load_commands(file, file_size, &info, 1) != 0 ||
        exact_dylib_layout(&info, file_size) != 0 ||
        validate_regular_export_trie(file, &info) != 0) {
        free(file);
        return NULL;
    }

    mapped_image mapped;
    if (map_image(file, &info, &mapped) != 0) {
        free(file);
        return NULL;
    }
    singleton_handle.file = file;
    singleton_handle.file_size = file_size;
    singleton_handle.info = info;
    singleton_handle.mapped = mapped;
    singleton_handle.magic = TEST_HANDLE_MAGIC;
    return &singleton_handle;
}

void *macho_dlsym(void *handle, const char *symbol) {
    if (handle != &singleton_handle || singleton_handle.magic != TEST_HANDLE_MAGIC ||
        !symbol || symbol[0] == '\0')
        return NULL;
    uint64_t export_offset = 0;
    if (find_export(singleton_handle.file + singleton_handle.info.exports_offset,
                    singleton_handle.info.exports_size, symbol, &export_offset) != 0 ||
        export_offset > singleton_handle.mapped.span - 4u)
        return NULL;

    int executable_file_backed = 0;
    for (size_t i = 0; i < singleton_handle.info.segment_count; i++) {
        const segment_info *segment = &singleton_handle.info.segments[i];
        uint64_t segment_offset = segment->vmaddr - singleton_handle.mapped.base;
        if (segment->should_map && segment->filesize >= 4u &&
            (segment->initprot & VM_PROT_EXECUTE) != 0 &&
            export_offset >= segment_offset &&
            export_offset - segment_offset <= segment->filesize - 4u) {
            executable_file_backed = 1;
            break;
        }
    }
    if (!executable_file_backed)
        return NULL;
    return singleton_handle.mapped.memory + (size_t)export_offset;
}

static int validate_app_fixture(const uint8_t *image, size_t length,
                                const image_info *info) {
    static const uint32_t expected_code[] = {
        0xa9be7bfd, 0x910003fd, 0xa90153f3, 0xaa0003f3,
        0x10001f80, 0x52800041, 0xf9400270, 0xd63f0200,
        0xb4000120, 0xaa0003f4, 0xaa1403e0, 0x100020a1,
        0xf9400670, 0xd63f0200, 0xb4000060, 0xd63f0000,
        0x14000002, 0x12800000, 0xa94153f3, 0xa8c27bfd,
        0xd65f03c0
    };
    static const char expected_path[] = TEST_DYLIB_PATH;
    static const char expected_symbol[] = TEST_DYLIB_SYMBOL;
    if (length != TEST_PAGE_BYTES || info->segment_count != 1 ||
        info->entryoff != TEST_APP_ENTRY ||
        strcmp(info->segments[0].name, "__TEXT") != 0 ||
        info->segments[0].vmaddr != TEST_MAIN_BASE ||
        info->segments[0].vmsize != TEST_PAGE_BYTES ||
        info->segments[0].fileoff != 0 || info->segments[0].filesize != TEST_PAGE_BYTES ||
        info->segments[0].maxprot != 7 || info->segments[0].initprot != 5 ||
        memcmp(image + TEST_APP_ENTRY, expected_code, sizeof expected_code) != 0 ||
        memcmp(image + TEST_APP_PATH_OFFSET, expected_path, sizeof expected_path) != 0 ||
        memcmp(image + TEST_APP_SYMBOL_OFFSET, expected_symbol, sizeof expected_symbol) != 0)
        return -1;
    return 0;
}

static int run_probe(const char *path, const char *symbol, int flags) {
    void *handle = macho_dlopen(path, flags);
    if (!handle) {
        puts("MACHO_DLOPEN_REJECT_OK");
        return 0;
    }
    void *address = macho_dlsym(handle, symbol);
    if (!address) {
        puts("MACHO_DLSYM_REJECT_OK");
        test_runtime_unload();
        return 0;
    }
    puts("MACHO_DLSYM_EXPORT_OK");
    test_runtime_unload();
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "--probe") == 0) {
        char *end = NULL;
        errno = 0;
        long flags = strtol(argv[5], &end, 10);
        if (set_bundle_root(argv[2]) != 0 || errno != 0 || !end || *end != '\0' ||
            flags < 0 || flags > INT_MAX)
            return 2;
        return run_probe(argv[3], argv[4], (int)flags);
    }
    if (argc == 3 && strcmp(argv[1], "--probe-invalid-handle") == 0) {
        if (set_bundle_root(argv[2]) != 0)
            return 2;
        if (macho_dlsym((void *)(uintptr_t)1u, TEST_DYLIB_SYMBOL) != NULL)
            return 1;
        puts("MACHO_DLSYM_INVALID_HANDLE_REJECT_OK");
        return 0;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: %s <generated-app.macho> <bundle-root> | --probe <bundle> <path> <symbol> <flags>\n", argv[0]);
        return 2;
    }
    if (set_bundle_root(argv[2]) != 0)
        return 2;

    uint8_t *app_file = NULL;
    size_t app_size = 0;
    if (load_file(argv[1], &app_file, &app_size) != 0)
        return fail("could not read synthetic app fixture");
    image_info app_info;
    const char *reason = NULL;
    if (parse_image(app_file, app_size, MH_EXECUTE, &app_info, &reason) != 0 ||
        audit_load_commands(app_file, app_size, &app_info, 0) != 0 ||
        validate_app_fixture(app_file, app_size, &app_info) != 0) {
        free(app_file);
        return fail("app fixture did not match the exact synthetic MH_EXECUTE allowlist");
    }

    mapped_image app_map;
    if (map_image(app_file, &app_info, &app_map) != 0) {
        free(app_file);
        return 1;
    }
    uint8_t *entry = app_map.memory + (size_t)(app_map.entry_vmaddr - app_map.base);
    __builtin___clear_cache((char *)entry, (char *)entry + 4u * 21u);
    free(app_file);

    const struct macho_test_api api = {
        .open_fn = &macho_dlopen,
        .symbol_fn = &macho_dlsym,
    };
    int result = ((fixture_entry_fn)entry)(&api);
    test_runtime_unload();
    munmap(app_map.memory, app_map.span);
    if (result != 1337) {
        fprintf(stderr, "macho_dlopen_fixture: ARM64 app returned %d, expected 1337\n", result);
        return 1;
    }
    puts("MACHO_DLOPEN_DLSYM_FIXTURE_OK result=1337 handle=controlled symbol=_fixture_answer export-trie=1");
    return 0;
}

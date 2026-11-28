#ifndef OPEN_MINIS_TEST_LIBSYSTEM_BRIDGE_H
#define OPEN_MINIS_TEST_LIBSYSTEM_BRIDGE_H

/* Test-only Linux/AArch64 libc bridge. Never include this from production code. */
#include <stddef.h>
#include <stdio.h>

struct test_libsystem_imports {
    void (*abort_fn)(void);
    int (*fclose_fn)(FILE *stream);
    char *(*fgets_fn)(char *buffer, int size, FILE *stream);
    FILE *(*fopen_fn)(const char *path, const char *mode);
    char *(*getenv_fn)(const char *name);
    int (*remove_fn)(const char *path);
    int (*snprintf_fn)(char *buffer, size_t size, const char *format, ...);
    size_t (*strlen_fn)(const char *text);
};

enum test_libsystem_bind_result {
    TEST_LIBSYSTEM_BIND_OK = 0,
    TEST_LIBSYSTEM_BIND_UNSUPPORTED = 1,
    TEST_LIBSYSTEM_BIND_RUNTIME_REQUIRED = 2,
    TEST_LIBSYSTEM_BIND_INVALID = 3
};

/* Maps only reviewed Mach-O symbol names to direct Linux libc references. */
enum test_libsystem_bind_result test_libsystem_bind_import(
    struct test_libsystem_imports *imports,
    const char *macho_symbol);

#endif

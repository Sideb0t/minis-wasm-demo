#include "libsystem_bridge.h"

#include <stdlib.h>
#include <string.h>

/*
 * This file is test-only. The explicit assignments are the entire resolver:
 * there is deliberately no dlsym(), name-based host lookup, or loader shim.
 */
enum test_libsystem_bind_result test_libsystem_bind_import(
    struct test_libsystem_imports *imports,
    const char *macho_symbol)
{
    if (imports == NULL || macho_symbol == NULL || macho_symbol[0] == '\0') {
        return TEST_LIBSYSTEM_BIND_INVALID;
    }

    if (strcmp(macho_symbol, "_abort") == 0) {
        imports->abort_fn = &abort;
    } else if (strcmp(macho_symbol, "_fclose") == 0) {
        imports->fclose_fn = &fclose;
    } else if (strcmp(macho_symbol, "_fgets") == 0) {
        imports->fgets_fn = &fgets;
    } else if (strcmp(macho_symbol, "_fopen") == 0) {
        imports->fopen_fn = &fopen;
    } else if (strcmp(macho_symbol, "_getenv") == 0) {
        imports->getenv_fn = &getenv;
    } else if (strcmp(macho_symbol, "_remove") == 0) {
        imports->remove_fn = &remove;
    } else if (strcmp(macho_symbol, "_snprintf") == 0) {
        imports->snprintf_fn = &snprintf;
    } else if (strcmp(macho_symbol, "_strlen") == 0) {
        imports->strlen_fn = &strlen;
    } else if (strcmp(macho_symbol, "___stack_chk_fail") == 0 ||
               strcmp(macho_symbol, "___stack_chk_guard") == 0 ||
               strcmp(macho_symbol, "_dlopen") == 0 ||
               strcmp(macho_symbol, "_dlsym") == 0) {
        return TEST_LIBSYSTEM_BIND_RUNTIME_REQUIRED;
    } else {
        return TEST_LIBSYSTEM_BIND_UNSUPPORTED;
    }

    return TEST_LIBSYSTEM_BIND_OK;
}

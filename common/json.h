#ifndef COMMON_JSON_H
#define COMMON_JSON_H

#include <stddef.h>

// Very small helpers for JSON string building (not a full JSON library)
// Escapes a C string into JSON-safe content. Returns number of bytes written (excluding NUL) or -1 on truncation.
int json_escape(char *dst, size_t cap, const char *src);

// Build a simple flat object with one string key/value: {"key":"value"}
int json_kv(char *dst, size_t cap, const char *key, const char *value);

#endif // COMMON_JSON_H

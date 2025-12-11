#ifndef COMMON_FSUTIL_H
#define COMMON_FSUTIL_H

#include <stddef.h>

int ensure_dir(const char *path); // mkdir -p like
int atomic_write_file(const char *path, const void *data, size_t len);
int read_entire_file(const char *path, char **out_buf, size_t *out_len);

#endif // COMMON_FSUTIL_H

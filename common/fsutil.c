#include "fsutil.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int mkdir_one(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0)
    {
        if (S_ISDIR(st.st_mode))
            return 0;
        errno = ENOTDIR;
        return -1;
    }
    if (mkdir(path, 0777) == 0)
        return 0;
    return -1;
}

int ensure_dir(const char *path)
{
    if (!path || !*path)
        return -1;
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t n = strlen(tmp);
    if (tmp[n - 1] == '/')
        tmp[n - 1] = '\0';
    for (char *p = tmp + 1; *p; ++p)
    {
        if (*p == '/')
        {
            *p = '\0';
            mkdir_one(tmp);
            *p = '/';
        }
    }
    return mkdir_one(tmp);
}

int atomic_write_file(const char *path, const void *data, size_t len)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    const char *slash = strrchr(path, '/');
    if (slash)
    {
        char dir[512];
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir))
            dlen = sizeof(dir) - 1;
        memcpy(dir, path, dlen);
        dir[dlen] = '\0';
        ensure_dir(dir);
    }
    FILE *f = fopen(tmp, "wb");
    if (!f)
        return -1;
    if (len && fwrite(data, 1, len, f) != len)
    {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    fclose(f);
    if (rename(tmp, path) < 0)
    {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int read_entire_file(const char *path, char **out_buf, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0)
    {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0)
    {
        fclose(f);
        return -1;
    }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf)
    {
        fclose(f);
        return -1;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[n] = '\0';
    if (out_buf)
        *out_buf = buf;
    else
        free(buf);
    if (out_len)
        *out_len = n;
    return 0;
}

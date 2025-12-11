#include "auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t fnv1a64(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    const unsigned char *p = (const unsigned char *)s;
    while (*p)
    {
        h ^= *p++;
        h *= 1099511628211ULL;
    }
    return h;
}

static const char *SECRET = "nm-secret-key-2025";

int auth_make_ticket(const char *user, const char *file, uint32_t perms, uint32_t ttl_secs, char *out, int out_sz)
{
    time_t exp = time(NULL) + ttl_secs;
    char base[256];
    snprintf(base, sizeof(base), "%s|%s|%u|%ld", user, file, perms, (long)exp);
    char sigs[32];
    snprintf(sigs, sizeof(sigs), "%016llx", (unsigned long long)fnv1a64(base) ^ fnv1a64(SECRET));
    int n = snprintf(out, out_sz, "%s|%s", base, sigs);
    return (n > 0 && n < out_sz) ? 0 : -1;
}

int auth_verify_ticket(const char *ticket, char *user_out, int user_sz, char *file_out, int file_sz, uint32_t *perms_out)
{
    // parse user|file|perms|exp|sig
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", ticket);
    char *u = strtok(buf, "|");
    if (!u)
        return -1;
    char *f = strtok(NULL, "|");
    if (!f)
        return -1;
    char *p = strtok(NULL, "|");
    if (!p)
        return -1;
    char *e = strtok(NULL, "|");
    if (!e)
        return -1;
    char *s = strtok(NULL, "|");
    if (!s)
        return -1;
    char base[256];
    snprintf(base, sizeof(base), "%s|%s|%s|%s", u, f, p, e);
    char sigs[32];
    snprintf(sigs, sizeof(sigs), "%016llx", (unsigned long long)fnv1a64(base) ^ fnv1a64(SECRET));
    if (strcmp(sigs, s) != 0)
        return -2;
    long exp = atol(e);
    if (exp < time(NULL))
        return -3;
    if (user_out)
    {
        snprintf(user_out, user_sz, "%s", u);
    }
    if (file_out)
    {
        snprintf(file_out, file_sz, "%s", f);
    }
    if (perms_out)
    {
        *perms_out = (uint32_t)atoi(p);
    }
    return 0;
}

int auth_generate_salt(char *out, int out_sz)
{
    if (!out || out_sz < 9)
        return -1; // need at least 8 hex + NUL
    static int seeded = 0;
    if (!seeded)
    {
        srand((unsigned)time(NULL) ^ (unsigned)getpid());
        seeded = 1;
    }
    unsigned long long r = ((unsigned long long)rand() << 32) ^ (unsigned long long)rand();
    // write 8 to 16 hex chars depending on buffer
    int hexlen = out_sz - 1;
    if (hexlen > 16)
        hexlen = 16;
    if (hexlen < 8)
        hexlen = 8;
    char full[17];
    snprintf(full, sizeof(full), "%016llx", r);
    memcpy(out, full, (size_t)hexlen);
    out[hexlen] = '\0';
    return 0;
}

int auth_hash_password(const char *password, const char *salt, char *out_hex, int out_sz)
{
    if (!password || !salt || !out_hex || out_sz < 17)
        return -1;
    char buf[512];
    snprintf(buf, sizeof(buf), "%s|%s", salt, password);
    unsigned long long h = fnv1a64(buf) ^ fnv1a64(SECRET);
    snprintf(out_hex, (size_t)out_sz, "%016llx", h);
    return 0;
}

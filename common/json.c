#include "json.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int json_escape(char *dst, size_t cap, const char *src)
{
    size_t w = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; ++p)
    {
        char out[7] = {0};
        size_t need = 0;
        switch (*p)
        {
        case '"':
            need = 2;
            strcpy(out, "\"");
            break;
        case '\\':
            need = 2;
            strcpy(out, "\\");
            break;
        case '\b':
            need = 2;
            strcpy(out, "\b");
            break;
        case '\f':
            need = 2;
            strcpy(out, "\f");
            break;
        case '\n':
            need = 2;
            strcpy(out, "\n");
            break;
        case '\r':
            need = 2;
            strcpy(out, "\r");
            break;
        case '\t':
            need = 2;
            strcpy(out, "\t");
            break;
        default:
            if (*p < 0x20)
            { // control
                snprintf(out, sizeof(out), "\\u%04x", *p);
                need = strlen(out);
            }
            else
            {
                out[0] = (char)*p;
                out[1] = '\0';
                need = 1;
            }
        }
        if (w + need >= cap)
            return -1;
        memcpy(dst + w, out, need);
        w += need;
    }
    if (w >= cap)
        return -1;
    dst[w] = '\0';
    return (int)w;
}

int json_kv(char *dst, size_t cap, const char *key, const char *value)
{
    char k[256];
    char v[512];
    if (json_escape(k, sizeof(k), key) < 0)
        return -1;
    if (json_escape(v, sizeof(v), value) < 0)
        return -1;
    int n = snprintf(dst, cap, "{\"%s\":\"%s\"}", k, v);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return n;
}

// Simple in-memory registry for SS nodes and their files
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "nm_registry.h"
#include "../common/net.h"

typedef struct
{
    char name[128];
} RegFile;
typedef struct
{
    char addr[128];
    long last_seen;
    unsigned file_count;
    RegFile files[1024];
} RegNode;

static RegNode g_nodes[16];
static int g_node_count = 0;

static int find_node(const char *addr)
{
    for (int i = 0; i < g_node_count; i++)
    {
        if (strcmp(g_nodes[i].addr, addr) == 0)
            return i;
    }
    return -1;
}

int nm_registry_register(const char *addr, const char *files_csv)
{
    if (!addr || !*addr)
        return -1;
    int idx = find_node(addr);
    if (idx < 0)
    {
        if (g_node_count >= (int)(sizeof(g_nodes) / sizeof(g_nodes[0])))
            return -1;
        idx = g_node_count++;
        memset(&g_nodes[idx], 0, sizeof(g_nodes[idx]));
        snprintf(g_nodes[idx].addr, sizeof(g_nodes[idx].addr), "%s", addr);
    }
    g_nodes[idx].last_seen = (long)time(NULL);
    // Parse CSV of filenames
    g_nodes[idx].file_count = 0;
    if (files_csv && *files_csv)
    {
        const char *p = files_csv;
        while (*p)
        {
            while (*p == ',' || *p == ' ')
                p++;
            if (!*p)
                break;
            char name[128];
            size_t n = 0;
            while (*p && *p != ',' && n < sizeof(name) - 1)
            {
                name[n++] = *p++;
            }
            name[n] = '\0';
            if (n > 0 && g_nodes[idx].file_count < (unsigned)(sizeof(g_nodes[idx].files) / sizeof(g_nodes[idx].files[0])))
            {
                snprintf(g_nodes[idx].files[g_nodes[idx].file_count++].name, sizeof(g_nodes[idx].files[0].name), "%s", name);
            }
            if (*p == ',')
                p++;
        }
    }
    return 0;
}

int nm_registry_dump_lines(int (*emit)(const char *fmt, ...))
{
    if (!emit)
        return -1;
    emit("OK %d", g_node_count);
    for (int i = 0; i < g_node_count; i++)
    {
        emit("SS %s files=%u last_seen=%ld", g_nodes[i].addr, g_nodes[i].file_count, g_nodes[i].last_seen);
        // Print files as separate lines for readability
        for (unsigned j = 0; j < g_nodes[i].file_count; j++)
        {
            emit("  %s", g_nodes[i].files[j].name);
        }
    }
    emit("END");
    return 0;
}

int nm_registry_dump_fd(int cfd)
{
    net_writef(cfd, "OK %d", g_node_count);
    for (int i = 0; i < g_node_count; i++)
    {
        net_writef(cfd, "SS %s files=%u last_seen=%ld", g_nodes[i].addr, g_nodes[i].file_count, g_nodes[i].last_seen);
        for (unsigned j = 0; j < g_nodes[i].file_count; j++)
        {
            net_writef(cfd, "  %s", g_nodes[i].files[j].name);
        }
    }
    net_writeline(cfd, "END");
    return 0;
}

int nm_registry_list(nm_node_info_t *out, int max)
{
    if (!out || max <= 0)
        return -1;
    int n = g_node_count;
    if (n > max)
        n = max;
    for (int i = 0; i < n; i++)
    {
        snprintf(out[i].addr, sizeof(out[i].addr), "%s", g_nodes[i].addr);
        out[i].file_count = g_nodes[i].file_count;
    }
    return n;
}

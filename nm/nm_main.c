// Name Manager: minimal control server on 9000 issuing tickets and managing directory/ACL
#define _XOPEN_SOURCE 700
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <signal.h>
#include <limits.h>
#include <pthread.h>

#include "net.h"
#include "fsutil.h"
#include "net_proto.h"
#include "auth.h"
#include <stdbool.h>
#include "errors.h"
#include "nm_registry.h"
#include "net_proto.h"

typedef struct
{
    char user[64];
} User;
typedef struct
{
    char name[128];
    char owner[64];
    char ss_addr[128];
    char replica_addr[128];
    unsigned acl_count;
    struct
    {
        char user[64];
        unsigned perms;
    } acls[64];
} FileRec;
typedef struct
{
    char user[64];
    char ip[64];
    int port;
} ClientRec;

static User users[256];
static int user_count = 0;
static FileRec files[1024];
static int file_count = 0;
static ClientRec clients[256];
static int client_count = 0;
static const char *STATE = "nm_data/nm_state.txt";
static const char *USERS_DB = "nm_data/users.db"; // user:salt:hash:active
static const char *DEFAULT_SS = "10.42.0.1:9320"; // default SS addr
static const char *g_ss_addr = NULL;              // set from env SS_ADDR if provided
static const char *g_replica_addr = NULL;         // optional global replica (env REPLICA_ADDR)
// SS health tracking for failure detection
typedef struct
{
    char addr[128];
    int up;
    long long last_check_ms;
    long long last_change_ms;
} SsHealth;
static SsHealth ss_health[32];
static int ss_health_count = 0;
static long long now_ms(void);                                                                                           // forward decl exists later; provide prototype
static void nm_log(int fd, const char *op, const char *user, const char *file, const char *status, const char *details); // forward prototype
static int ss_health_find(const char *addr)
{
    for (int i = 0; i < ss_health_count; i++)
    {
        if (strcmp(ss_health[i].addr, addr) == 0)
            return i;
    }
    return -1;
}
static int ss_probe_once(const char *addr)
{
    char host[128];
    int port = 0;
    if (sscanf(addr, "%127[^:]:%d", host, &port) != 2)
        return 0;
    int fd = net_connect(host, port);
    if (fd >= 0)
    {
        close(fd);
        return 1;
    }
    return 0;
}
static int ss_health_ensure(const char *addr)
{
    if (!addr || !addr[0])
        return -1;
    int i = ss_health_find(addr);
    if (i >= 0)
        return i;
    if (ss_health_count < (int)(sizeof(ss_health) / sizeof(ss_health[0])))
    {
        snprintf(ss_health[ss_health_count].addr, sizeof(ss_health[0].addr), "%s", addr);
        ss_health[ss_health_count].up = 1;
        ss_health[ss_health_count].last_check_ms = 0;
        ss_health[ss_health_count].last_change_ms = 0;
        return ss_health_count++;
    }
    return -1;
}
static void ss_health_tick(void)
{
    static int seeded_registry = 0;
    if (g_ss_addr)
    {
        ss_health_ensure(g_ss_addr);
        if (!seeded_registry)
            nm_registry_register(g_ss_addr, "");
    }
    if (g_replica_addr)
    {
        ss_health_ensure(g_replica_addr);
        if (!seeded_registry)
            nm_registry_register(g_replica_addr, "");
    }
    for (int i = 0; i < file_count; i++)
    {
        if (files[i].ss_addr[0])
            ss_health_ensure(files[i].ss_addr);
        if (files[i].replica_addr[0])
            ss_health_ensure(files[i].replica_addr);
    }
    seeded_registry = 1;
    long long t = now_ms();
    const long long PERIOD = 5000; // 5s
    for (int i = 0; i < ss_health_count; i++)
    {
        if (t - ss_health[i].last_check_ms < PERIOD)
            continue;
        int was = ss_health[i].up;
        int now = ss_probe_once(ss_health[i].addr);
        ss_health[i].last_check_ms = t;
        if (now != was)
        {
            ss_health[i].up = now;
            ss_health[i].last_change_ms = t;
            nm_log(-1, now ? "SS_UP" : "SS_DOWN", NULL, ss_health[i].addr, "OK", "probe");
        }
    }
}

// ---------------- Per-user SS assignment (primary+replica) ----------------
typedef struct
{
    int used;
    char user[64];
    char primary[128];
    char replica[128];
} UserSsEnt;
#define USER_SS_MAP_SIZE 1024
static UserSsEnt g_user_ss[USER_SS_MAP_SIZE];

// Lightweight in-NM load tracker per SS address (counts files assigned)
typedef struct
{
    char addr[128];
    unsigned files;
} SsLoad;
static SsLoad g_ss_load[32];
static int g_ss_load_count = 0;
static int ss_load_index(const char *addr)
{
    if (!addr || !*addr)
        return -1;
    for (int i = 0; i < g_ss_load_count; i++)
    {
        if (strcmp(g_ss_load[i].addr, addr) == 0)
            return i;
    }
    if (g_ss_load_count < (int)(sizeof(g_ss_load) / sizeof(g_ss_load[0])))
    {
        snprintf(g_ss_load[g_ss_load_count].addr, sizeof(g_ss_load[0].addr), "%s", addr);
        g_ss_load[g_ss_load_count].files = 0;
        return g_ss_load_count++;
    }
    return -1;
}
static void ss_load_inc(const char *addr)
{
    int i = ss_load_index(addr);
    if (i >= 0)
        g_ss_load[i].files++;
}
static void ss_load_dec(const char *addr)
{
    int i = ss_load_index(addr);
    if (i >= 0 && g_ss_load[i].files > 0)
        g_ss_load[i].files--;
}

static unsigned hash_user_str(const char *s)
{
    // djb2
    unsigned long h = 5381;
    int c;
    while ((c = *s++))
        h = ((h << 5) + h) + (unsigned char)c;
    return (unsigned)h;
}
static int user_ss_find_slot(const char *user)
{
    unsigned h = hash_user_str(user) % USER_SS_MAP_SIZE;
    for (unsigned i = 0; i < USER_SS_MAP_SIZE; i++)
    {
        unsigned p = (h + i) % USER_SS_MAP_SIZE;
        if (!g_user_ss[p].used)
            return (int)p; // free slot
        if (strcmp(g_user_ss[p].user, user) == 0)
            return (int)p; // found
    }
    return -1;
}
static int user_ss_get(const char *user, const char **pri, const char **rep)
{
    int p = user_ss_find_slot(user);
    if (p < 0)
        return -1;
    if (!g_user_ss[p].used)
        return -1;
    if (pri)
        *pri = g_user_ss[p].primary;
    if (rep)
        *rep = g_user_ss[p].replica;
    return 0;
}
static int user_ss_set(const char *user, const char *pri, const char *rep)
{
    int p = user_ss_find_slot(user);
    if (p < 0)
        return -1;
    g_user_ss[p].used = 1;
    snprintf(g_user_ss[p].user, sizeof(g_user_ss[p].user), "%s", user);
    snprintf(g_user_ss[p].primary, sizeof(g_user_ss[p].primary), "%s", pri ? pri : "");
    snprintf(g_user_ss[p].replica, sizeof(g_user_ss[p].replica), "%s", rep ? rep : "");
    return 0;
}

// Choose two least-loaded SS nodes from registry; fall back to env/defaults
static void choose_two_least_loaded(char out1[128], char out2[128])
{
    out1[0] = '\0';
    out2[0] = '\0';
    // Prefer NM-local load counters when available
    if (g_ss_load_count > 0)
    {
        // find min load value
        unsigned minv = UINT_MAX;
        for (int i = 0; i < g_ss_load_count; i++)
        {
            if (g_ss_load[i].files < minv)
                minv = g_ss_load[i].files;
        }
        // collect all with minv
        int idxs[32];
        int ic = 0;
        for (int i = 0; i < g_ss_load_count && ic < 32; i++)
        {
            if (g_ss_load[i].files == minv)
                idxs[ic++] = i;
        }
        if (ic >= 2)
        {
            int a = rand() % ic;
            int b = rand() % ic;
            while (b == a && ic > 1)
                b = rand() % ic;
            snprintf(out1, 128, "%s", g_ss_load[idxs[a]].addr);
            snprintf(out2, 128, "%s", g_ss_load[idxs[b]].addr);
            return;
        }
        // otherwise pick smallest and then next smallest
        int m1 = -1, m2 = -1;
        for (int i = 0; i < g_ss_load_count; i++)
        {
            if (m1 < 0 || g_ss_load[i].files < g_ss_load[m1].files)
                m1 = i;
        }
        unsigned min2 = UINT_MAX;
        for (int i = 0; i < g_ss_load_count; i++)
        {
            if (i == m1)
                continue;
            if (g_ss_load[i].files < min2)
                min2 = g_ss_load[i].files;
        }
        // collect ties for second min
        int sidx[32];
        int sc = 0;
        for (int i = 0; i < g_ss_load_count && sc < 32; i++)
        {
            if (i == m1)
                continue;
            if (g_ss_load[i].files == min2)
                sidx[sc++] = i;
        }
        if (m1 >= 0)
            snprintf(out1, 128, "%s", g_ss_load[m1].addr);
        if (sc > 0)
        {
            int pick = rand() % sc;
            snprintf(out2, 128, "%s", g_ss_load[sidx[pick]].addr);
        }
        if (out1[0])
            return;
    }
    // Fallback to registry snapshot
    nm_node_info_t nodes[32];
    int n = nm_registry_list(nodes, 32);
    if (n <= 0)
    {
        const char *ssa = g_ss_addr ? g_ss_addr : DEFAULT_SS;
        snprintf(out1, 128, "%s", ssa);
        if (g_replica_addr)
            snprintf(out2, 128, "%s", g_replica_addr);
        return;
    }
    // find min
    unsigned minv = UINT_MAX;
    for (int i = 0; i < n; i++)
    {
        if ((unsigned)nodes[i].file_count < minv)
            minv = (unsigned)nodes[i].file_count;
    }
    int idxs[32];
    int ic = 0;
    for (int i = 0; i < n && ic < 32; i++)
    {
        if ((unsigned)nodes[i].file_count == minv)
            idxs[ic++] = i;
    }
    if (ic >= 2)
    {
        int a = rand() % ic;
        int b = rand() % ic;
        while (b == a && ic > 1)
            b = rand() % ic;
        snprintf(out1, 128, "%s", nodes[idxs[a]].addr);
        snprintf(out2, 128, "%s", nodes[idxs[b]].addr);
        return;
    }
    int m1 = -1;
    for (int i = 0; i < n; i++)
    {
        if (m1 < 0 || nodes[i].file_count < nodes[m1].file_count)
            m1 = i;
    }
    unsigned min2 = UINT_MAX;
    for (int i = 0; i < n; i++)
    {
        if (i == m1)
            continue;
        if ((unsigned)nodes[i].file_count < min2)
            min2 = (unsigned)nodes[i].file_count;
    }
    int sidx[32];
    int sc = 0;
    for (int i = 0; i < n && sc < 32; i++)
    {
        if (i == m1)
            continue;
        if ((unsigned)nodes[i].file_count == min2)
            sidx[sc++] = i;
    }
    if (m1 >= 0)
    {
        snprintf(out1, 128, "%s", nodes[m1].addr);
    }
    if (sc > 0)
    {
        int pick = rand() % sc;
        snprintf(out2, 128, "%s", nodes[sidx[pick]].addr);
    }
}

// --- NM-driven replication helpers (best-effort) ---
static void ss_send_repl_create(const char *ss_addr, const char *owner, const char *fname)
{
    if (!ss_addr || !ss_addr[0])
        return;
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return;
    int fd = net_connect(host, port);
    if (fd < 0)
        return;
    net_writef(fd, "REPL_CREATE %s %s", owner ? owner : "-", fname ? fname : "-");
    close(fd);
}

// Folders registry (simple flat list)
static char folders[256][128];
static int folder_count = 0;

// -------- Efficient search structures: sorted index + cache --------
static int sorted_idx[1024];
static int sorted_count = 0;
static unsigned search_version = 1;
typedef struct
{
    char prefix[128];
    int lo;
    int hi;
    unsigned version;
    unsigned age;
} SearchCacheItem;
#define SEARCH_CACHE_CAP 32
static SearchCacheItem search_cache[SEARCH_CACHE_CAP];
static unsigned cache_tick = 1;

static int cmp_by_name_idx(const void *a, const void *b)
{
    int ia = *(const int *)a, ib = *(const int *)b;
    return strcmp(files[ia].name, files[ib].name);
}
static void sorted_rebuild(void)
{
    sorted_count = file_count;
    for (int i = 0; i < sorted_count; i++)
        sorted_idx[i] = i;
    qsort(sorted_idx, sorted_count, sizeof(sorted_idx[0]), cmp_by_name_idx);
    search_version++;
}
static int lower_bound_prefix(const char *key)
{
    int lo = 0, hi = sorted_count;
    while (lo < hi)
    {
        int mid = (lo + hi) / 2;
        const char *nm = files[sorted_idx[mid]].name;
        if (strcmp(nm, key) < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static void cache_put(const char *prefix, int lo, int hi)
{
    int slot = -1;
    unsigned oldest = ~0u;
    for (int i = 0; i < SEARCH_CACHE_CAP; i++)
    {
        if (search_cache[i].prefix[0] == 0)
        {
            slot = i;
            break;
        }
        if (search_cache[i].age < oldest)
        {
            oldest = search_cache[i].age;
            slot = i;
        }
    }
    snprintf(search_cache[slot].prefix, sizeof(search_cache[slot].prefix), "%s", prefix);
    search_cache[slot].lo = lo;
    search_cache[slot].hi = hi;
    search_cache[slot].version = search_version;
    search_cache[slot].age = cache_tick++;
}
static int cache_get(const char *prefix, int *lo, int *hi)
{
    for (int i = 0; i < SEARCH_CACHE_CAP; i++)
    {
        if (search_cache[i].prefix[0] && strcmp(search_cache[i].prefix, prefix) == 0 && search_cache[i].version == search_version)
        {
            *lo = search_cache[i].lo;
            *hi = search_cache[i].hi;
            search_cache[i].age = cache_tick++;
            return 1;
        }
    }
    return 0;
}

// Fast filename index (open addressing)
#define NAME_HASH_SIZE 2048
static int name_idx[NAME_HASH_SIZE];
static unsigned long long name_sig[NAME_HASH_SIZE];

static unsigned long long fnv1a64(const char *s)
{
    const unsigned long long FNV_OFF = 1469598103934665603ULL, FNV_PRIME = 1099511628211ULL;
    unsigned long long h = FNV_OFF;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p)
    {
        h ^= *p;
        h *= FNV_PRIME;
    }
    return h;
}
static void index_init(void)
{
    for (int i = 0; i < NAME_HASH_SIZE; i++)
    {
        name_idx[i] = -1;
        name_sig[i] = 0;
    }
}
static void index_put_name(const char *name, int value)
{
    unsigned long long h = fnv1a64(name);
    for (int i = 0; i < NAME_HASH_SIZE; i++)
    {
        int pos = (int)((h + (unsigned)i) % NAME_HASH_SIZE);
        if (name_idx[pos] == -1 || name_sig[pos] == h)
        {
            name_idx[pos] = value;
            name_sig[pos] = h;
            return;
        }
    }
}
static int index_get_name(const char *name)
{
    unsigned long long h = fnv1a64(name);
    for (int i = 0; i < NAME_HASH_SIZE; i++)
    {
        int pos = (int)((h + (unsigned)i) % NAME_HASH_SIZE);
        if (name_idx[pos] == -1)
            return -1;
        if (name_sig[pos] == h)
            return name_idx[pos];
    }
    return -1;
}

static int dir_find_file(const char *name)
{
    int idx = index_get_name(name);
    if (idx >= 0 && idx < file_count && strcmp(files[idx].name, name) == 0)
        return idx;
    for (int i = 0; i < file_count; i++)
        if (strcmp(files[i].name, name) == 0)
        {
            index_put_name(name, i);
            return i;
        }
    return -1;
}
// Small LRU cache for filename -> index mapping to demonstrate caching hits
#define LRU_CAP 32
typedef struct
{
    char name[128];
    int idx;
    unsigned age;
} LruItem;
static LruItem lru[LRU_CAP];
static unsigned lru_tick = 1;
static int lru_get(const char *name)
{
    int best = -1;
    for (int i = 0; i < LRU_CAP; i++)
    {
        if (lru[i].name[0] && strcmp(lru[i].name, name) == 0)
        {
            lru[i].age = lru_tick++;
            best = lru[i].idx;
            break;
        }
    }
    return best;
}
static void lru_put(const char *name, int idx)
{
    int slot = -1;
    unsigned oldest = ~0u;
    for (int i = 0; i < LRU_CAP; i++)
    {
        if (!lru[i].name[0])
        {
            slot = i;
            break;
        }
        if (lru[i].age < oldest)
        {
            oldest = lru[i].age;
            slot = i;
        }
    }
    snprintf(lru[slot].name, sizeof(lru[slot].name), "%s", name);
    lru[slot].idx = idx;
    lru[slot].age = lru_tick++;
}

static int dir_find_file_cached(const char *name, int *cache_hit)
{
    if (cache_hit)
        *cache_hit = 0;
    int i = lru_get(name);
    if (i >= 0)
    {
        if (cache_hit)
            *cache_hit = 1;
        return i;
    }
    i = dir_find_file(name);
    if (i >= 0)
        lru_put(name, i);
    return i;
}

static int user_find(const char *u)
{
    for (int i = 0; i < user_count; i++)
        if (strcmp(users[i].user, u) == 0)
            return i;
    return -1;
}

static void save_state(void)
{
    // Crash-safe persistence using atomic_write_file
    ensure_dir("nm_data");
    size_t cap = 4096;
    size_t len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return;
    buf[0] = '\0';
// Helper lambda-like macro to append
#define APPEND_FMT(fmt, ...)                                  \
    do                                                        \
    {                                                         \
        char tmp[512];                                        \
        int w = snprintf(tmp, sizeof(tmp), fmt, __VA_ARGS__); \
        if (w < 0)                                            \
        {                                                     \
            free(buf);                                        \
            return;                                           \
        }                                                     \
        if (len + (size_t)w + 1 > cap)                        \
        {                                                     \
            size_t ncap = cap;                                \
            while (len + (size_t)w + 1 > ncap)                \
                ncap *= 2;                                    \
            char *nb = (char *)realloc(buf, ncap);            \
            if (!nb)                                          \
            {                                                 \
                free(buf);                                    \
                return;                                       \
            }                                                 \
            buf = nb;                                         \
            cap = ncap;                                       \
        }                                                     \
        memcpy(buf + len, tmp, (size_t)w);                    \
        len += (size_t)w;                                     \
        buf[len] = '\0';                                      \
    } while (0)
    for (int i = 0; i < file_count; i++)
    {
        FileRec *r = &files[i];
        APPEND_FMT("F %s\t%s\t%s\t%s\t%u\n", r->name, r->owner, r->ss_addr, r->replica_addr, r->acl_count);
        for (unsigned j = 0; j < r->acl_count; j++)
        {
            APPEND_FMT("A %s\t%u\n", r->acls[j].user, r->acls[j].perms);
        }
    }
    for (int i = 0; i < user_count; i++)
    {
        APPEND_FMT("U %s\n", users[i].user);
    }
    for (int i = 0; i < folder_count; i++)
    {
        APPEND_FMT("D %s\n", folders[i]);
    }
    (void)atomic_write_file(STATE, buf, len); // best-effort
    free(buf);
#undef APPEND_FMT
}
static void load_state(void)
{
    FILE *f = fopen(STATE, "rb");
    if (!f)
        return;
    char line[512];
    FileRec *cur = NULL;
    while (fgets(line, sizeof(line), f))
    {
        if (line[0] == 'F')
        {
            cur = &files[file_count++];
            memset(cur, 0, sizeof(*cur));
            unsigned aclc = 0;
            cur->replica_addr[0] = '\0';
            // Support both legacy (no replica) and new format
            int parts = sscanf(line + 1, " %127[^\t]\t%63[^\t]\t%127[^\t]\t%127[^\t]\t%u", cur->name, cur->owner, cur->ss_addr, cur->replica_addr, &aclc);
            if (parts < 5)
            { // try legacy without replica
                aclc = 0;
                cur->replica_addr[0] = '\0';
                sscanf(line + 1, " %127[^\t]\t%63[^\t]\t%127[^\t]\t%u", cur->name, cur->owner, cur->ss_addr, &aclc);
            }
            cur->acl_count = 0;
            index_put_name(cur->name, file_count - 1);
            (void)aclc;
        }
        else if (line[0] == 'A' && cur)
        {
            unsigned p = 0;
            char u[64];
            if (sscanf(line + 1, " %63[^\t]\t%u", u, &p) == 2)
            {
                snprintf(cur->acls[cur->acl_count].user, sizeof(cur->acls[cur->acl_count].user), "%s", u);
                cur->acls[cur->acl_count].perms = p;
                cur->acl_count++;
            }
        }
        else if (line[0] == 'U')
        {
            char u[64];
            if (sscanf(line + 1, " %63s", u) == 1)
            {
                snprintf(users[user_count++].user, sizeof(users[0].user), "%s", u);
            }
        }
        else if (line[0] == 'D')
        {
            if (folder_count < 256)
            {
                char d[128];
                if (sscanf(line + 1, " %127s", d) == 1)
                {
                    snprintf(folders[folder_count++], sizeof(folders[0]), "%s", d);
                }
            }
        }
    }
    fclose(f);
}

// --- Simple user password DB helpers (demo-grade) ---
static int userdb_get(const char *user, char *salt, size_t salt_sz, char *hash, size_t hash_sz, int *active)
{
    FILE *f = fopen(USERS_DB, "r");
    if (!f)
        return -1;
    char line[256];
    int found = -1;
    while (fgets(line, sizeof(line), f))
    {
        char u[64], s[32], h[32];
        int act = 0;
        if (sscanf(line, "%63[^:]:%31[^:]:%31[^:]:%d", u, s, h, &act) == 4)
        {
            if (strcmp(u, user) == 0)
            {
                if (salt && salt_sz)
                    snprintf(salt, salt_sz, "%s", s);
                if (hash && hash_sz)
                    snprintf(hash, hash_sz, "%s", h);
                if (active)
                    *active = act;
                found = 0;
                break;
            }
        }
    }
    fclose(f);
    return found;
}
static int userdb_put_new(const char *user)
{
    // Create DB file if missing
    ensure_dir("nm_data");
    FILE *f = fopen(USERS_DB, "a");
    if (!f)
        return -1;
    fclose(f);
    return 0;
}
static int userdb_add_signup(const char *user, const char *salt, const char *hash)
{
    if (userdb_put_new(user) != 0)
        return -1;
    // Check not exists
    if (userdb_get(user, NULL, 0, NULL, 0, NULL) == 0)
        return -2;
    FILE *f = fopen(USERS_DB, "a");
    if (!f)
        return -1;
    fprintf(f, "%s:%s:%s:%d\n", user, salt, hash, 0);
    fclose(f);
    return 0;
}
static int userdb_set_active(const char *user, int active)
{
    FILE *f = fopen(USERS_DB, "r");
    if (!f)
        return -1;
    char *buf = NULL;
    size_t cap = 0, len = 0;
    char line[256];
    while (fgets(line, sizeof(line), f))
    {
        char u[64], s[32], h[32];
        int act = 0;
        int ok = sscanf(line, "%63[^:]:%31[^:]:%31[^:]:%d", u, s, h, &act);
        if (ok == 4)
        {
            if (strcmp(u, user) == 0)
                act = active;
            char tmp[256];
            int w = snprintf(tmp, sizeof(tmp), "%s:%s:%s:%d\n", u, s, h, act);
            if (len + (size_t)w + 1 > cap)
            {
                size_t ncap = cap ? cap * 2 : 1024;
                while (ncap < len + (size_t)w + 1)
                    ncap *= 2;
                char *nb = realloc(buf, ncap);
                if (!nb)
                {
                    free(buf);
                    fclose(f);
                    return -1;
                }
                buf = nb;
                cap = ncap;
            }
            memcpy(buf + len, tmp, (size_t)w);
            len += (size_t)w;
            buf[len] = '\0';
        }
    }
    fclose(f);
    if (!buf)
        return -1;
    int rc = atomic_write_file(USERS_DB, buf, len);
    free(buf);
    return rc;
}
static void search_init(void)
{
    memset(search_cache, 0, sizeof(search_cache));
    cache_tick = 1;
    sorted_rebuild();
}

static void peer_str(int fd, char *out, size_t n)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0)
    {
        const char *ip = inet_ntoa(sa.sin_addr);
        snprintf(out, n, "%s:%d", ip ? ip : "-", (int)ntohs(sa.sin_port));
    }
    else
    {
        snprintf(out, n, "-:-");
    }
}
static void local_str(int fd, char *out, size_t n)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) == 0)
    {
        const char *ip = inet_ntoa(sa.sin_addr);
        snprintf(out, n, "%s:%d", ip ? ip : "-", (int)ntohs(sa.sin_port));
    }
    else
    {
        snprintf(out, n, "-:-");
    }
}
static long long now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}
static long long g_req_start_ms = 0; /* set at start of handle_client for latency measurement */
static void nm_log(int fd, const char *op, const char *user, const char *file, const char *status, const char *details)
{
    char peer[64];
    char local[64];
    peer_str(fd, peer, sizeof(peer));
    local_str(fd, local, sizeof(local));
    long ts = time(NULL);
    long long latency = 0;
    if (g_req_start_ms)
        latency = now_ms() - g_req_start_ms;
    fprintf(stderr,
            "{\"ts\":%ld,\"component\":\"NM\",\"peer\":\"%s\",\"local\":\"%s\",\"user\":\"%s\",\"op\":\"%s\",\"file\":\"%s\",\"status\":\"%s\",\"details\":\"%s\",\"latency_ms\":%lld,\"search_ver\":%u}\n",
            ts, peer, local, user ? user : "-", op ? op : "-", file ? file : "-", status ? status : "-", details ? details : "-", latency, search_version);
}

static void build_request_path(const char *fname, char *out, size_t n)
{
    // Sanitize fname into a flat filename for requests store
    char tmp[256];
    size_t L = strlen(fname);
    if (L >= sizeof(tmp))
        L = sizeof(tmp) - 1;
    for (size_t i = 0; i < L; i++)
    {
        tmp[i] = (fname[i] == '/') ? '_' : fname[i];
    }
    tmp[L] = '\0';
    // Ensure base fits in out with prefix/suffix
    const char *prefix = "nm_data/requests/";
    const char *suffix = ".req";
    size_t maxBase = (n > strlen(prefix) + strlen(suffix) + 1) ? (n - strlen(prefix) - strlen(suffix) - 1) : 0;
    if (strlen(tmp) > maxBase)
        tmp[maxBase] = '\0';
    snprintf(out, n, "%s%s%s", prefix, tmp, suffix);
}

static int ss_send_create(const char *ss_addr, const char *owner, const char *fname)
{
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    int fd = net_connect(host, port);
    if (fd < 0)
        return -1;
    net_writef(fd, "CREATE %s %s", owner, fname);
    char line[256];
    int n = net_readline(fd, line, sizeof(line));
    close(fd);
    return (n > 0 && strncmp(line, "OK", 2) == 0) ? 0 : -1;
}

// Probe SS for INFO and extract owner if the file exists.
static int ss_info_owner(const char *ss_addr, const char *user_for_ticket, const char *fname, char *owner_out, size_t owner_sz)
{
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    int fd = net_connect(host, port);
    if (fd < 0)
        return -1;
    char tok[256];
    auth_make_ticket(user_for_ticket, fname, PERM_READ, 30, tok, sizeof(tok));
    net_writef(fd, "INFO %s %s", tok, fname);
    char line[512];
    int n = net_readline(fd, line, sizeof(line));
    close(fd);
    if (n <= 0 || strncmp(line, "OK", 2) != 0)
        return -1;
    const char *p = strstr(line, "owner=");
    if (!p)
        return -1;
    p += 6;
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\r' && p[i] != '\n' && i + 1 < owner_sz)
    {
        owner_out[i] = p[i];
        i++;
    }
    owner_out[i] = '\0';
    return (i > 0) ? 0 : -1;
}

static int has_read_access(FileRec *fr, const char *user)
{
    if (strcmp(fr->owner, user) == 0)
        return 1;
    for (unsigned j = 0; j < fr->acl_count; j++)
    {
        if (strcmp(fr->acls[j].user, user) == 0 && (fr->acls[j].perms & PERM_READ))
            return 1;
    }
    return 0;
}

static int ss_info_counts(const char *ss_addr, const char *owner, const char *fname,
                          size_t *out_sent, size_t *out_words, size_t *out_chars,
                          long *out_created, long *out_modified, long *out_access)
{
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    int fd = net_connect(host, port);
    if (fd < 0)
        return -1;
    char tok[256];
    auth_make_ticket(owner, fname, PERM_READ, 30, tok, sizeof(tok));
    net_writef(fd, "INFO %s %s", tok, fname);
    char line[512];
    int n = net_readline(fd, line, sizeof(line));
    close(fd);
    if (n <= 0 || strncmp(line, "OK", 2) != 0)
        return -1;
    // Parse flexible tokens: X_sentences Y_words Z_chars created=T modified=U access=V
    size_t s = 0, w = 0, c = 0;
    long cr = 0, mo = 0, ac = 0;
    char *p = line + 2;
    // sentences
    char *t = strstr(p, "_sentences");
    if (t)
    {
        size_t val = 0;
        sscanf(p, " %zu", &val);
        s = val;
    }
    t = strstr(line, "_words");
    if (t)
    {
        size_t val = 0;
        sscanf(t - 10 > line ? t - 10 : line, " %zu", &val);
        w = val;
    }
    t = strstr(line, "_chars");
    if (t)
    {
        size_t val = 0;
        sscanf(t - 10 > line ? t - 10 : line, " %zu", &val);
        c = val;
    }
    t = strstr(line, "created=");
    if (t)
    {
        sscanf(t + 8, "%ld", &cr);
    }
    t = strstr(line, "modified=");
    if (t)
    {
        sscanf(t + 9, "%ld", &mo);
    }
    t = strstr(line, "access=");
    if (t)
    {
        sscanf(t + 7, "%ld", &ac);
    }
    if (out_sent)
        *out_sent = s;
    if (out_words)
        *out_words = w;
    if (out_chars)
        *out_chars = c;
    if (out_created)
        *out_created = cr;
    if (out_modified)
        *out_modified = mo;
    if (out_access)
        *out_access = ac;
    return 0;
}

static int ss_info_meta(const char *ss_addr, const char *owner, const char *fname,
                        size_t *sent, size_t *words, size_t *chars,
                        long *created, long *modified, long *access,
                        char *owner_out, size_t owner_sz, char *access_user, size_t access_user_sz)
{
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    int fd = net_connect(host, port);
    if (fd < 0)
        return -1;
    char tok[256];
    auth_make_ticket(owner, fname, PERM_READ, 30, tok, sizeof(tok));
    net_writef(fd, "INFO %s %s", tok, fname);
    char line[512];
    int n = net_readline(fd, line, sizeof(line));
    close(fd);
    if (n <= 0 || strncmp(line, "OK", 2) != 0)
        return -1;
    // Parse fields
    size_t s = 0, w = 0, c = 0;
    long cr = 0, mo = 0, ac = 0;
    char own[128] = "-", au[128] = "-";
    sscanf(line, "OK %zu_sentences %zu_words %zu_chars created=%ld modified=%ld access=%ld owner=%127s access_user=%127s", &s, &w, &c, &cr, &mo, &ac, own, au);
    if (sent)
        *sent = s;
    if (words)
        *words = w;
    if (chars)
        *chars = c;
    if (created)
        *created = cr;
    if (modified)
        *modified = mo;
    if (access)
        *access = ac;
    if (owner_out)
    {
        snprintf(owner_out, owner_sz, "%s", own);
    }
    if (access_user)
    {
        snprintf(access_user, access_user_sz, "%s", au);
    }
    return 0;
}

// ---- Recovery sync helpers ----
static int ss_read_text(const char *ss_addr, const char *owner, const char *fname, char **out, size_t *out_len)
{
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    int sfd = net_connect(host, port);
    if (sfd < 0)
        return -1;
    char tok[256];
    auth_make_ticket(owner, fname, PERM_READ, 30, tok, sizeof(tok));
    net_writef(sfd, "READ %s %s", tok, fname);
    char line[256];
    if (net_readline(sfd, line, sizeof(line)) <= 0 || strncmp(line, "OK", 2) != 0)
    {
        close(sfd);
        return -1;
    }
    size_t cap = 0, len = 0;
    char *buf = NULL;
    char l2[1024];
    while (1)
    {
        int r = net_readline(sfd, l2, sizeof(l2));
        if (r <= 0)
            break;
        if (strncmp(l2, "END", 3) == 0)
            break;
        size_t bl = strlen(l2);
        if (len + bl + 1 > cap)
        {
            size_t ncap = cap ? cap * 2 : 4096;
            while (ncap < len + bl + 1)
                ncap *= 2;
            char *nb = realloc(buf, ncap);
            if (!nb)
            {
                free(buf);
                buf = NULL;
                len = 0;
                break;
            }
            buf = nb;
            cap = ncap;
        }
        memcpy(buf + len, l2, bl);
        len += bl;
        buf[len] = '\0';
    }
    close(sfd);
    if (!buf)
    {
        buf = strdup("");
        len = 0;
    }
    if (out)
        *out = buf;
    if (out_len)
        *out_len = len;
    return 0;
}
static int ss_repl_put_to(const char *ss_addr, const char *fname, const char *buf, size_t len)
{
    char host[128];
    int port = 0;
    if (sscanf(ss_addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    int fd = net_connect(host, port);
    if (fd < 0)
        return -1;
    net_writef(fd, "REPL_PUT %s", fname);
    if (len > 0)
    {
        ssize_t wr = write(fd, buf, len);
        (void)wr;
    }
    net_writeline(fd, "");
    net_writeline(fd, "END");
    close(fd);
    return 0;
}

// --- NM-driven replication on change notifications ---
typedef struct
{
    char user[64];
    char file[128];
    char src[128];
    char op[32];
} ChangeJob;
static void *change_repl_worker(void *arg)
{
    ChangeJob *j = (ChangeJob *)arg;
    if (!j)
    {
        return NULL;
    }
    const char *pri = NULL, *rep = NULL;
    user_ss_get(j->user, &pri, &rep);
    const char *dst = NULL;
    if (pri && rep && *pri && *rep)
    {
        if (strcmp(j->src, pri) == 0)
            dst = rep;
        else if (strcmp(j->src, rep) == 0)
            dst = pri;
    }
    // Fallback: consult file table if user mapping missing
    if (!dst || !*dst)
    {
        for (int i = 0; i < file_count; i++)
        {
            if (strcmp(files[i].owner, j->user) == 0 && strcmp(files[i].name, j->file) == 0)
            {
                if (files[i].replica_addr[0] && strcmp(j->src, files[i].replica_addr) == 0)
                    dst = files[i].ss_addr;
                else
                    dst = files[i].replica_addr;
                break;
            }
        }
    }
    if (dst && *dst && strcmp(dst, j->src) != 0)
    {
        char *txt = NULL;
        size_t n = 0;
        if (ss_read_text(j->src, j->user, j->file, &txt, &n) == 0)
        {
            ss_repl_put_to(dst, j->file, txt, n);
            if (txt)
                free(txt);
        }
    }
    free(j);
    return NULL;
}
static void nm_recover_sync(const char *addr, int logfd)
{
    // Bidirectional: if addr is primary, pull from replica; if addr is replica, pull from primary.
    for (int i = 0; i < file_count; i++)
    {
        int is_primary = (strcmp(files[i].ss_addr, addr) == 0);
        int is_replica = (files[i].replica_addr[0] && strcmp(files[i].replica_addr, addr) == 0);
        if (!is_primary && !is_replica)
            continue;
        const char *src = NULL;
        const char *dst = addr;
        if (is_primary)
            src = files[i].replica_addr[0] ? files[i].replica_addr : NULL;
        else if (is_replica)
            src = files[i].ss_addr;
        if (!src)
            continue;
        char owner_probe[64] = "";
        int present = (ss_info_owner(dst, files[i].owner, files[i].name, owner_probe, sizeof(owner_probe)) == 0);
        long mod_dst = 0;
        size_t w_dst = 0, c_dst = 0;
        if (present)
            ss_info_counts(dst, files[i].owner, files[i].name, NULL, &w_dst, &c_dst, NULL, &mod_dst, NULL);
        long mod_src = 0;
        size_t w_src = 0, c_src = 0;
        ss_info_counts(src, files[i].owner, files[i].name, NULL, &w_src, &c_src, NULL, &mod_src, NULL);
        int need_update = 0;
        if (!present)
            need_update = 1;
        else if (mod_src > mod_dst)
            need_update = 1;
        else if (w_src != w_dst || c_src != c_dst)
            need_update = 1;
        if (need_update)
        {
            char *txt = NULL;
            size_t n = 0;
            if (ss_read_text(src, files[i].owner, files[i].name, &txt, &n) == 0)
            {
                ss_repl_put_to(dst, files[i].name, txt, n);
                nm_log(logfd, "RECOVER_SYNC", files[i].owner, files[i].name, "OK", present ? (is_primary ? "primary_refresh" : "replica_refresh") : (is_primary ? "primary_create" : "replica_create"));
                free(txt);
            }
            else
            {
                nm_log(logfd, "RECOVER_SYNC", files[i].owner, files[i].name, "ERR", is_primary ? "read_replica_fail" : "read_primary_fail");
            }
        }
    }
}

static void handle_client(int cfd)
{
    g_req_start_ms = now_ms();
    char line[1024];
    if (net_readline(cfd, line, sizeof(line)) <= 0)
    {
        close(cfd);
        return;
    }
    char cmd[32];
    cmd[0] = '\0';
    sscanf(line, "%31s", cmd);
    if (strcmp(cmd, "HELLO") == 0)
    {
        char u[64];
        if (sscanf(line + 5, " %63s", u) == 1)
        {
            if (user_find(u) < 0)
                snprintf(users[user_count++].user, sizeof(users[0].user), "%s", u);
            net_writef(cfd, "OK hello %s", u);
            nm_log(cfd, "HELLO", u, NULL, "OK", "");
        }
        else
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "HELLO", NULL, NULL, "ERR_BADREQ", "");
        }
    }
    else if (strcmp(cmd, "CHANGED") == 0)
    {
        // CHANGED <user> <file> <src_ss_addr> <op>
        char u[64], fname[128], src[128], opx[32];
        if (sscanf(line + 7, " %63s %127s %127s %31s", u, fname, src, opx) < 3)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            ChangeJob *job = (ChangeJob *)calloc(1, sizeof(ChangeJob));
            if (job)
            {
                snprintf(job->user, sizeof(job->user), "%s", u);
                snprintf(job->file, sizeof(job->file), "%s", fname);
                snprintf(job->src, sizeof(job->src), "%s", src);
                snprintf(job->op, sizeof(job->op), "%s", (opx[0] ? opx : "PUT"));
                pthread_t th;
                pthread_attr_t at;
                pthread_attr_init(&at);
                pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
                if (pthread_create(&th, &at, change_repl_worker, job) != 0)
                {
                    free(job);
                }
                pthread_attr_destroy(&at);
            }
            net_writef(cfd, "OK async");
        }
    }
    else if (strcmp(cmd, "VIEW") == 0)
    {
        int all = 0, longl = 0;
        char userx[64] = "";
        char a[64] = "", b[64] = "";
        int tokc = sscanf(line + 4, " %63s %63s", a, b);
        if (tokc >= 1)
        {
            if (a[0] == '-')
            {
                if (strchr(a, 'a'))
                    all = 1;
                if (strchr(a, 'l'))
                    longl = 1;
            }
            else
                snprintf(userx, sizeof(userx), "%s", a);
        }
        if (tokc >= 2)
        {
            if (b[0] == '-')
            {
                if (strchr(b, 'a'))
                    all = 1;
                if (strchr(b, 'l'))
                    longl = 1;
            }
            else if (!userx[0])
                snprintf(userx, sizeof(userx), "%s", b);
        }
        net_writef(cfd, "OK %d", file_count);
        if (!longl)
        {
            for (int i = 0; i < file_count; i++)
            {
                if (!all && userx[0] && !has_read_access(&files[i], userx))
                    continue;
                net_writef(cfd, "%s", files[i].name);
            }
        }
        else
        {
            net_writef(cfd, "FILENAME | WORDS | CHARS | LAST_ACCESS | OWNER");
            for (int i = 0; i < file_count; i++)
            {
                if (!all && userx[0] && !has_read_access(&files[i], userx))
                    continue;
                size_t ws = 0, wd = 0, ch = 0;
                long acc = 0;
                ss_info_counts(files[i].ss_addr, files[i].owner, files[i].name, &ws, &wd, &ch, NULL, NULL, &acc);
                char tbuf[32] = "-";
                if (acc > 0)
                {
                    time_t tt = (time_t)acc;
                    struct tm tmv;
                    localtime_r(&tt, &tmv);
                    strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M", &tmv);
                }
                net_writef(cfd, "%s | %zu | %zu | %s | %s", files[i].name, wd, ch, tbuf, files[i].owner);
            }
        }
        net_writeline(cfd, "END");
        nm_log(cfd, "VIEW", userx[0] ? userx : NULL, NULL, "OK", longl ? "-l" : "");
    }
    else if (strcmp(cmd, "LIST") == 0)
    {
        net_writef(cfd, "OK %d", user_count);
        for (int i = 0; i < user_count; i++)
            net_writef(cfd, "%s", users[i].user);
        net_writeline(cfd, "END");
        nm_log(cfd, "LIST", NULL, NULL, "OK", "");
    }
    else if (strcmp(cmd, "CLIENTS") == 0)
    {
        net_writef(cfd, "OK %d", client_count);
        for (int i = 0; i < client_count; i++)
        {
            net_writef(cfd, "%s %s %d", clients[i].user, clients[i].ip, clients[i].port);
        }
        net_writeline(cfd, "END");
        nm_log(cfd, "CLIENTS", NULL, NULL, "OK", "");
    }
    else if (strcmp(cmd, "REGSS") == 0)
    {
        // REGSS <host:port>  (manually register an SS address into NM registry)
        char addr[128];
        if (sscanf(line + 5, " %127s", addr) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            if (nm_registry_register(addr, "") == 0)
            {
                // Initialize local load tracker index
                (void)ss_load_index(addr);
                net_writef(cfd, "OK registered %s", addr);
            }
            else
            {
                net_writef(cfd, "ERR %d fail", ERR_INTERNAL);
            }
        }
    }
    else if (strcmp(cmd, "CLIENTSS") == 0)
    {
        // CLIENTSS <user> -> OK <primary> <replica?> (replica may be '-')
        char u[64];
        if (sscanf(line + 8, " %63s", u) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            const char *pri = NULL, *rep = NULL;
            if (user_ss_get(u, &pri, &rep) == 0 && pri && *pri)
            {
                net_writef(cfd, "OK %s %s", pri, (rep && *rep) ? rep : "-");
            }
            else
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
            }
        }
    }
    else if (strcmp(cmd, "SEARCH") == 0)
    {
        char prefix[128];
        if (sscanf(line + 6, " %127s", prefix) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            // Try cache first
            int lo = 0, hi = 0;
            int hit = cache_get(prefix, &lo, &hi);
            if (!hit)
            {
                // binary search range on sorted names: [prefix, prefix+\x7F)
                char upper[129];
                size_t L = strlen(prefix);
                if (L > sizeof(upper) - 2)
                    L = sizeof(upper) - 2;
                memcpy(upper, prefix, L);
                upper[L] = (char)0x7F;
                upper[L + 1] = '\0';
                lo = lower_bound_prefix(prefix);
                hi = lower_bound_prefix(upper);
                cache_put(prefix, lo, hi);
            }
            int cnt = (hi > lo) ? (hi - lo) : 0;
            net_writef(cfd, "OK %d", cnt);
            for (int i = lo; i < hi; i++)
            {
                net_writeline(cfd, files[sorted_idx[i]].name);
            }
            net_writeline(cfd, "END");
            nm_log(cfd, "SEARCH", NULL, prefix, "OK", hit ? "cache_hit" : "");
        }
    }
    else if (strcmp(cmd, "INFO") == 0)
    {
        char fname[128], userx[64];
        if (sscanf(line + 4, " %127s %63s", fname, userx) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
            }
            else
            { // permission check for READ
                int allowed = (strcmp(files[i].owner, userx) == 0);
                if (!allowed)
                {
                    for (unsigned j = 0; j < files[i].acl_count; j++)
                    {
                        if (strcmp(files[i].acls[j].user, userx) == 0 && (files[i].acls[j].perms & PERM_READ))
                        {
                            allowed = 1;
                            break;
                        }
                    }
                }
                if (!allowed)
                {
                    net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                }
                else
                {
                    size_t s = 0, w = 0, ch = 0;
                    long cr = 0, mo = 0, ac = 0;
                    char own[64] = "-", au[64] = "-";
                    ss_info_meta(files[i].ss_addr, files[i].owner, files[i].name, &s, &w, &ch, &cr, &mo, &ac, own, sizeof(own), au, sizeof(au));
                    // Format ACLs: user:perm
                    char aclbuf[1024];
                    aclbuf[0] = '\0';
                    for (unsigned j = 0; j < files[i].acl_count; j++)
                    {
                        char t[64];
                        snprintf(t, sizeof(t), "%s:%s", files[i].acls[j].user, (files[i].acls[j].perms & PERM_WRITE) ? "W" : "R");
                        if (j > 0)
                            strncat(aclbuf, ",", sizeof(aclbuf) - strlen(aclbuf) - 1);
                        strncat(aclbuf, t, sizeof(aclbuf) - strlen(aclbuf) - 1);
                    }
                    net_writef(cfd, "OK file=%s owner=%s %zu_words %zu_chars created=%ld modified=%ld access=%ld access_user=%s ACL=[%s]", files[i].name, own, w, ch, cr, mo, ac, au, aclbuf);
                }
            }
        }
    }
    else if (strcmp(cmd, "SS") == 0)
    {
        nm_registry_dump_fd(cfd);
        nm_log(cfd, "SS", NULL, NULL, "OK", "");
    }
    else if (strcmp(cmd, "HEALTH") == 0)
    {
        // Dump SS health table maintained by NM probes
        long long now = now_ms();
        net_writef(cfd, "OK %d", ss_health_count);
        for (int i = 0; i < ss_health_count; i++)
        {
            long long since = ss_health[i].last_change_ms ? (now - ss_health[i].last_change_ms) : 0;
            net_writef(cfd, "SS %s %s since_ms=%lld", ss_health[i].addr, ss_health[i].up ? "UP" : "DOWN", since);
        }
        net_writeline(cfd, "END");
        nm_log(cfd, "HEALTH", NULL, NULL, "OK", "");
    }
    else if (strcmp(cmd, "SIGNUP") == 0)
    {
        char u[64], pw[128];
        if (sscanf(line + 6, " %63s %127s", u, pw) < 2)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "SIGNUP", NULL, NULL, "ERR_BADREQ", "");
        }
        else
        {
            char salt[32];
            if (auth_generate_salt(salt, sizeof(salt)) != 0)
            {
                net_writef(cfd, "ERR %d internal", ERR_UNAVAILABLE);
            }
            else
            {
                char hex[32];
                if (auth_hash_password(pw, salt, hex, sizeof(hex)) != 0)
                {
                    net_writef(cfd, "ERR %d internal", ERR_UNAVAILABLE);
                }
                else
                {
                    if (userdb_add_signup(u, salt, hex) == 0)
                    {
                        if (user_find(u) < 0 && user_count < 256)
                            snprintf(users[user_count++].user, sizeof(users[0].user), "%s", u);
                        save_state();
                        net_writef(cfd, "OK user_created");
                        nm_log(cfd, "SIGNUP", u, NULL, "OK", "");
                    }
                    else
                    {
                        net_writef(cfd, "ERR %d exists", ERR_CONFLICT);
                        nm_log(cfd, "SIGNUP", u, NULL, "ERR_CONFLICT", "exists");
                    }
                }
            }
        }
    }
    else if (strcmp(cmd, "LOGIN") == 0)
    {
        char u[64], pw[128];
        if (sscanf(line + 5, " %63s %127s", u, pw) < 2)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "LOGIN", NULL, NULL, "ERR_BADREQ", "");
        }
        else
        {
            char salt[32] = "", hex[32] = "";
            int active = 0;
            if (userdb_get(u, salt, sizeof(salt), hex, sizeof(hex), &active) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "LOGIN", u, NULL, "ERR_NOAUTH", "no_user");
            }
            else
            {
                char chk[32];
                if (auth_hash_password(pw, salt, chk, sizeof(chk)) != 0)
                {
                    net_writef(cfd, "ERR %d internal", ERR_UNAVAILABLE);
                }
                else if (strcmp(chk, hex) != 0)
                {
                    net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                    nm_log(cfd, "LOGIN", u, NULL, "ERR_NOAUTH", "bad_pw");
                }
                else
                {
                    (void)userdb_set_active(u, 1);
                    net_writef(cfd, "OK logged_in");
                    nm_log(cfd, "LOGIN", u, NULL, "OK", "");
                }
            }
        }
    }
    else if (strcmp(cmd, "VIEWUSERS") == 0)
    {
        // VIEWUSERS <adminUser>
        char admin[64];
        if (sscanf(line + 9, " %63s", admin) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "VIEWUSERS", NULL, NULL, "ERR_BADREQ", "parse");
        }
        else if (strcmp(admin, "admin") != 0)
        {
            net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
            nm_log(cfd, "VIEWUSERS", admin, NULL, "ERR_NOAUTH", "not_admin");
        }
        else
        {
            FILE *f = fopen(USERS_DB, "r");
            if (!f)
            {
                net_writef(cfd, "OK 0");
                net_writeline(cfd, "END");
                nm_log(cfd, "VIEWUSERS", admin, NULL, "OK", "empty");
            }
            else
            {
                // First count
                int count = 0;
                char line2[256];
                while (fgets(line2, sizeof(line2), f))
                {
                    if (strchr(line2, ':'))
                        count++;
                }
                rewind(f);
                net_writef(cfd, "OK %d", count);
                while (fgets(line2, sizeof(line2), f))
                {
                    char u[64], s[32], h[32];
                    int act = 0;
                    if (sscanf(line2, "%63[^:]:%31[^:]:%31[^:]:%d", u, s, h, &act) == 4)
                    {
                        net_writef(cfd, "USER %s salt=%s hash=%s active=%d", u, s, h, act);
                    }
                }
                fclose(f);
                net_writeline(cfd, "END");
                nm_log(cfd, "VIEWUSERS", admin, NULL, "OK", "dump");
            }
        }
    }
    else if (strcmp(cmd, "ERRORS") == 0)
    {
        FILE *f = fopen("common/error_codes.json", "rb");
        if (!f)
        {
            net_writeline(cfd, "ERR 9 internal");
        }
        else
        {
            net_writeline(cfd, "OK");
            char buf[256];
            size_t n;
            while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
            {
                ssize_t wr = write(cfd, buf, n);
                (void)wr;
            }
            fclose(f);
            net_writeline(cfd, "");
            net_writeline(cfd, "END");
        }
    }
    else if (strcmp(cmd, "CREATEFOLDER") == 0)
    {
        // CREATEFOLDER <path> <user>
        // Supports nested paths a/b/c; creates intermediate components if missing.
        char path[256], userx[64];
        if (sscanf(line + 12, " %255s %63s", path, userx) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            // Normalize: remove trailing slashes
            size_t L = strlen(path);
            while (L > 0 && path[L - 1] == '/')
            {
                path[--L] = '\0';
            }
            // Reject empty
            if (!path[0])
            {
                net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            }
            else
            {
                // Iterate components
                char work[256];
                snprintf(work, sizeof(work), "%s", path);
                char *p = work;
                char component[256];
                while (*p)
                {
                    size_t ci = 0;
                    while (p[0] && p[0] != '/' && ci < sizeof(component) - 1)
                    {
                        component[ci++] = *p++;
                    }
                    component[ci] = '\0';
                    // Build cumulative path
                    static char accum[256];
                    if (accum[0] == 0)
                        snprintf(accum, sizeof(accum), "%s", component);
                    else
                    {
                        size_t al = strlen(accum);
                        if (al + 1 + ci + 1 < sizeof(accum))
                        {
                            accum[al] = '/';
                            memcpy(accum + al + 1, component, ci + 1);
                        }
                        else
                        {
                            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
                            accum[0] = '\0';
                            break;
                        }
                    }
                    // Ensure uniqueness
                    int found = 0;
                    for (int i = 0; i < folder_count; i++)
                    {
                        if (strcmp(folders[i], accum) == 0)
                        {
                            found = 1;
                            break;
                        }
                    }
                    if (!found)
                    {
                        if (folder_count < 256)
                        {
                            snprintf(folders[folder_count++], sizeof(folders[0]), "%s", accum);
                        }
                        else
                        {
                            net_writef(cfd, "ERR %d limit", ERR_UNAVAILABLE);
                            accum[0] = '\0';
                            break;
                        }
                    }
                    if (p[0] == '/')
                        p++;
                    if (!p[0])
                        break; // next loop
                }
                if (folders[0][0])
                {
                    save_state();
                }
                if (path[0])
                    net_writef(cfd, "OK");
            }
        }
    }
    else if (strcmp(cmd, "VIEWFOLDER") == 0)
    {
        // VIEWFOLDER <folder> [flags] [user]
        // flags: -a (all ACL ignore), -l (long), -R (recursive deep listing)
        char f1[256] = "", f2[64] = "", f3[64] = "";
        if (sscanf(line + 10, " %255s %63s %63s", f1, f2, f3) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            // normalize folder
            size_t L = strlen(f1);
            while (L > 0 && f1[L - 1] == '/')
                f1[--L] = '\0';
            char folder[256];
            snprintf(folder, sizeof(folder), "%s", f1);
            int all = 0, longl = 0, recursive = 0;
            char userx[64] = "";
            char *flags[2] = {f2, f3};
            for (int fi = 0; fi < 2; fi++)
            {
                if (!flags[fi][0])
                    continue;
                if (flags[fi][0] == '-')
                {
                    if (strchr(flags[fi], 'a'))
                        all = 1;
                    if (strchr(flags[fi], 'l'))
                        longl = 1;
                    if (strchr(flags[fi], 'R'))
                        recursive = 1;
                }
                else if (!userx[0])
                    snprintf(userx, sizeof(userx), "%s", flags[fi]);
            }
            size_t FL = strlen(folder);
            // Pass 1 gather
            int idxs[1024];
            int ic = 0;
            for (int i = 0; i < file_count; i++)
            {
                if (strncmp(files[i].name, folder, FL) == 0 && files[i].name[FL] == '/')
                {
                    if (!recursive)
                    {
                        // Only immediate child: ensure only one more segment not deeper than next '/'
                        const char *rest = files[i].name + FL + 1;
                        const char *slash = strchr(rest, '/');
                        if (slash)
                            continue; // deeper path excluded
                    }
                    if (!all && userx[0] && !has_read_access(&files[i], userx))
                        continue;
                    if (ic < 1024)
                        idxs[ic++] = i;
                }
            }
            if (!longl)
            {
                net_writef(cfd, "OK %d", ic);
                for (int k = 0; k < ic; k++)
                {
                    const char *rest = files[idxs[k]].name + FL + 1;
                    net_writeline(cfd, rest);
                }
                net_writeline(cfd, "END");
            }
            else
            {
                net_writef(cfd, "OK %d", ic);
                net_writef(cfd, "FILENAME | WORDS | CHARS | LAST_ACCESS | OWNER");
                for (int k = 0; k < ic; k++)
                {
                    FileRec *fr = &files[idxs[k]];
                    size_t ws = 0, wd = 0, ch = 0;
                    long acc = 0;
                    ss_info_counts(fr->ss_addr, fr->owner, fr->name, &ws, &wd, &ch, NULL, NULL, &acc);
                    char tbuf[32] = "-";
                    if (acc > 0)
                    {
                        time_t tt = (time_t)acc;
                        struct tm tmv;
                        localtime_r(&tt, &tmv);
                        strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M", &tmv);
                    }
                    const char *rest = fr->name + FL + 1;
                    net_writef(cfd, "%s | %zu | %zu | %s | %s", rest, wd, ch, tbuf, fr->owner);
                }
                net_writeline(cfd, "END");
            }
        }
    }
    else if (strcmp(cmd, "CREATE") == 0)
    {
        char u[64], fname[128];
        if (sscanf(line + 6, " %127[\x21-\x7E] %63s", fname, u) < 2)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "CREATE", u, NULL, "ERR_BADREQ", "");
        }
        else
        {
            if (dir_find_file(fname) >= 0)
            {
                net_writef(cfd, "ERR %d exists", ERR_CONFLICT);
                nm_log(cfd, "CREATE", u, fname, "ERR_CONFLICT", "exists");
            }
            else
            {
                // Choose storage servers based on per-user assignment
                const char *ssa = NULL;
                const char *rep = NULL;
                if (user_ss_get(u, &ssa, &rep) != 0 || !ssa || !*ssa)
                {
                    char pbuf[128] = "", rbuf[128] = "";
                    choose_two_least_loaded(pbuf, rbuf);
                    user_ss_set(u, pbuf, rbuf);
                    ssa = g_user_ss[user_ss_find_slot(u)].primary;
                    rep = g_user_ss[user_ss_find_slot(u)].replica;
                }
                if (!ssa || !*ssa)
                    ssa = g_ss_addr ? g_ss_addr : DEFAULT_SS;
                if (ss_send_create(ssa, u, fname) == 0)
                {
                    FileRec *r = &files[file_count++];
                    memset(r, 0, sizeof(*r));
                    snprintf(r->name, sizeof(r->name), "%s", fname);
                    snprintf(r->owner, sizeof(r->owner), "%s", u);
                    snprintf(r->ss_addr, sizeof(r->ss_addr), "%s", ssa);
                    if (rep && *rep)
                    {
                        snprintf(r->replica_addr, sizeof(r->replica_addr), "%s", rep);
                        ss_send_repl_create(r->replica_addr, r->owner, r->name);
                    }
                    r->acl_count = 0;
                    // Update in-NM load counters for scheduling
                    ss_load_inc(r->ss_addr);
                    if (r->replica_addr[0])
                        ss_load_inc(r->replica_addr);
                    save_state();
                    sorted_rebuild();
                    net_writef(cfd, "OK created %s", fname);
                    nm_log(cfd, "CREATE", u, fname, "OK", "");
                }
                else
                {
                    // If SS says non-OK, it may already exist. Probe INFO and register idempotently.
                    char owner_probe[64] = "";
                    if (ss_info_owner(ssa, u, fname, owner_probe, sizeof(owner_probe)) == 0)
                    {
                        FileRec *r = &files[file_count++];
                        memset(r, 0, sizeof(*r));
                        snprintf(r->name, sizeof(r->name), "%s", fname);
                        snprintf(r->owner, sizeof(r->owner), "%s", owner_probe[0] ? owner_probe : u);
                        snprintf(r->ss_addr, sizeof(r->ss_addr), "%s", ssa);
                        r->acl_count = 0;
                        save_state();
                        sorted_rebuild();
                        net_writef(cfd, "ERR %d exists", ERR_CONFLICT);
                        nm_log(cfd, "CREATE", u, fname, "ERR_CONFLICT", "exists-registered");
                    }
                    else
                    {
                        net_writef(cfd, "ERR %d ss_fail", ERR_UNAVAILABLE);
                        nm_log(cfd, "CREATE", u, fname, "ERR_UNAVAILABLE", "ss_fail");
                    }
                }
            }
        }
    }
    else if (strcmp(cmd, "LOOKUP") == 0)
    {
        char op[16], fname[128], user[64];
        if (sscanf(line + 6, " %15s %127s %63s", op, fname, user) < 3)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "LOOKUP", NULL, NULL, "ERR_BADREQ", "");
        }
        else
        {
            int hit = 0;
            int i = dir_find_file_cached(fname, &hit);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "LOOKUP", user, fname, "ERR_NOTFOUND", "");
            }
            else
            {
                unsigned need = 0;
                if (strcmp(op, "READ") == 0 || strcmp(op, "STREAM") == 0 || strcmp(op, "VIEWCHECKPOINT") == 0 || strcmp(op, "LISTCHECKPOINTS") == 0)
                    need = PERM_READ;
                else if (strcmp(op, "WRITE") == 0 || strcmp(op, "REVERT") == 0 || strcmp(op, "CHECKPOINT") == 0 || strcmp(op, "UNDO") == 0)
                    need = PERM_WRITE; // WRITE/REVERT/CHECKPOINT/UNDO require write authority
                unsigned granted = 0;
                if (strcmp(files[i].owner, user) == 0)
                    granted = PERM_READ | PERM_WRITE;
                else
                {
                    for (unsigned j = 0; j < files[i].acl_count; j++)
                    {
                        if (strcmp(files[i].acls[j].user, user) == 0)
                        {
                            granted = files[i].acls[j].perms;
                            break;
                        }
                    }
                }
                if ((granted & need) != need)
                {
                    net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                    nm_log(cfd, "LOOKUP", user, fname, "ERR_NOAUTH", hit ? "cache_hit" : "");
                }
                else
                {
                    char tok[256];
                    auth_make_ticket(user, fname, granted, 60, tok, sizeof(tok));
                    // Choose primary if healthy else replica
                    const char *primary = files[i].ss_addr[0] ? files[i].ss_addr : (g_ss_addr ? g_ss_addr : DEFAULT_SS);
                    int hidx = ss_health_find(primary);
                    const char *ssa = primary; // optimistic: always try primary first
                    // If health marked down OR previous probe failed, prefer replica first (if exists)
                    if (hidx >= 0 && !ss_health[hidx].up && files[i].replica_addr[0])
                    {
                        ssa = files[i].replica_addr;
                    }
                    int ok = 0;
                    char host[128];
                    int port = 0;
                    if (sscanf(ssa, "%127[^:]:%d", host, &port) == 2)
                    {
                        int tfd = net_connect(host, port);
                        if (tfd >= 0)
                        {
                            close(tfd);
                            ok = 1;
                        }
                    }
                    // If initial target failed and we tried replica first, fall back to primary; if we tried primary, attempt replica.
                    const char *return_addr = NULL;
                    if (!ok)
                    {
                        const char *alt = (strcmp(ssa, primary) == 0 && files[i].replica_addr[0]) ? files[i].replica_addr : primary;
                        if (alt && alt != ssa && sscanf(alt, "%127[^:]:%d", host, &port) == 2)
                        {
                            int tfd2 = net_connect(host, port);
                            if (tfd2 >= 0)
                            {
                                close(tfd2);
                                ok = 1;
                                return_addr = alt;
                            }
                        }
                    }
                    if (!return_addr)
                        return_addr = ok ? ssa : primary;
                    net_writef(cfd, "OK %s %s", return_addr, tok);
                    nm_log(cfd, "LOOKUP", user, fname, "OK", ok ? (hit ? "cache_hit" : "") : "failover");
                }
            }
        }
    }
    else if (strcmp(cmd, "EXEC") == 0)
    {
        char fname[128], user[64];
        if (sscanf(line + 4, " %127s %63s", fname, user) < 2)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "EXEC", user, fname, "ERR_NOTFOUND", "");
            }
            else if (!has_read_access(&files[i], user))
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "EXEC", user, fname, "ERR_NOAUTH", "");
            }
            else
            {
                char host[128];
                int port = 0;
                const char *ssa = files[i].ss_addr[0] ? files[i].ss_addr : (g_ss_addr ? g_ss_addr : DEFAULT_SS);
                if (sscanf(ssa, "%127[^:]:%d", host, &port) != 2)
                {
                    net_writef(cfd, "ERR %d bad_ss", ERR_UNAVAILABLE);
                    nm_log(cfd, "EXEC", user, fname, "ERR_UNAVAILABLE", "bad_ss");
                }
                else
                {
                    int sfd = net_connect(host, port);
                    if (sfd < 0)
                    {
                        net_writef(cfd, "ERR %d ss_down", ERR_UNAVAILABLE);
                        nm_log(cfd, "EXEC", user, fname, "ERR_UNAVAILABLE", "ss_down");
                    }
                    else
                    {
                        char tok[256];
                        auth_make_ticket(user, fname, PERM_READ, 30, tok, sizeof(tok));
                        // Fetch raw file bytes to avoid normalization adding trailing punctuation
                        net_writef(sfd, "GETRAW %s %s", tok, fname);
                        char rline[1024];
                        if (net_readline(sfd, rline, sizeof(rline)) <= 0 || strncmp(rline, "OK", 2) != 0)
                        {
                            close(sfd);
                            net_writef(cfd, "ERR %d read_fail", ERR_UNAVAILABLE);
                            nm_log(cfd, "EXEC", user, fname, "ERR_UNAVAILABLE", "read_fail");
                        }
                        else
                        {
                            char *script = NULL;
                            size_t cap = 0, len = 0;
                            int saw_end = 0;
                            char buf2[1024];
                            while (1)
                            {
                                int rr = net_readline(sfd, buf2, sizeof(buf2));
                                if (rr <= 0)
                                    break;
                                if (strncmp(buf2, "END", 3) == 0)
                                {
                                    saw_end = 1;
                                    break;
                                }
                                size_t bl = strlen(buf2);
                                // Trim CR
                                while (bl > 0 && (unsigned char)buf2[bl - 1] == '\r')
                                {
                                    buf2[--bl] = '\0';
                                }
                                // Trim trailing spaces/tabs to stabilize punctuation check
                                while (bl > 0 && (buf2[bl - 1] == ' ' || buf2[bl - 1] == '\t'))
                                {
                                    buf2[--bl] = '\0';
                                }
                                // Conservative strip: if the line ends with a single '.', drop it to counter prose normalization.
                                if (bl > 0 && buf2[bl - 1] == '.')
                                {
                                    buf2[--bl] = '\0';
                                }
                                if (len + bl + 1 > cap)
                                {
                                    size_t ncap = cap ? cap * 2 : 4096;
                                    while (ncap < len + bl + 2)
                                        ncap *= 2;
                                    char *nb = realloc(script, ncap);
                                    if (!nb)
                                    {
                                        free(script);
                                        script = NULL;
                                        break;
                                    }
                                    script = nb;
                                    cap = ncap;
                                }
                                // Append line and ensure newline separator for shell semantics
                                memcpy(script + len, buf2, bl);
                                len += bl;
                                script[len++] = '\n';
                                script[len] = '\0';
                            }
                            close(sfd);
                            if (!saw_end)
                            {
                                // SS went down mid-stream while fetching script; do not execute partial text
                                free(script);
                                net_writef(cfd, "ERR %d ss_down_mid_exec", ERR_UNAVAILABLE);
                                nm_log(cfd, "EXEC", user, fname, "ERR_UNAVAILABLE", "mid_stream");
                            }
                            else
                            {
                                // Final safety pass: strip trailing '.' from each line to undo prose punctuation
                                if (script && len > 0)
                                {
                                    size_t i = 0;
                                    while (i < len)
                                    {
                                        // find end of line
                                        size_t j = i;
                                        while (j < len && script[j] != '\n')
                                            j++;
                                        if (j > i)
                                        {
                                            // trim whitespace before EOL
                                            size_t p = j;
                                            while (p > i && (script[p - 1] == ' ' || script[p - 1] == '\t' || script[p - 1] == '\r'))
                                                p--;
                                            if (p > i && script[p - 1] == '.')
                                            {
                                                // remove the dot at p-1
                                                memmove(script + p - 1, script + p, len - p);
                                                len--;
                                                j--; // line shrinks by 1
                                            }
                                        }
                                        i = (j < len) ? (j + 1) : j;
                                    }
                                }
                                char tpath[] = "/tmp/nm_exec_XXXXXX";
                                int tfd = mkstemp(tpath);
                                if (tfd >= 0)
                                {
                                    ssize_t wr = write(tfd, script ? script : "", len);
                                    (void)wr;
                                    close(tfd);
                                }
                                // Write a copy for debugging/inspection
                                ensure_dir("nm_data");
                                FILE *dbg = fopen("nm_data/last_exec.sh", "wb");
                                if (dbg)
                                {
                                    fwrite(script ? script : "", 1, len, dbg);
                                    fclose(dbg);
                                }
                                // Safety limits before execution
                                const size_t MAX_SCRIPT_BYTES = 64 * 1024; // 64KB max
                                const size_t MAX_SCRIPT_LINES = 2048;      // avoid huge scripts
                                size_t line_count = 0;
                                if (script)
                                {
                                    for (size_t i = 0; i < len; i++)
                                    {
                                        if (script[i] == '\n')
                                            line_count++;
                                    }
                                }
                                if (len > MAX_SCRIPT_BYTES || line_count > MAX_SCRIPT_LINES)
                                {
                                    unlink(tpath);
                                    free(script);
                                    net_writef(cfd, "ERR %d too_large", ERR_BADREQ);
                                    nm_log(cfd, "EXEC", user, fname, "ERR_BADREQ", "too_large");
                                    net_writeline(cfd, "END");
                                }
                                else
                                {
                                    net_writeline(cfd, "OK");
                                    // Run EXEC from configurable CWD; default to nm_data so file operations apply to NM's data directory
                                    char prev_cwd[PATH_MAX];
                                    int did_chdir = 0;
                                    if (getcwd(prev_cwd, sizeof(prev_cwd)))
                                    {
                                        const char *exec_cwd = getenv("NM_EXEC_CWD");
                                        if (exec_cwd && *exec_cwd)
                                        {
                                            if (chdir(exec_cwd) == 0)
                                                did_chdir = 1;
                                        }
                                        if (!did_chdir)
                                        {
                                            if (chdir("nm_data") == 0)
                                                did_chdir = 1;
                                        }
                                    }
                                    char cmdsh[256];
                                    snprintf(cmdsh, sizeof(cmdsh), "timeout 5s /bin/sh < %s 2>&1", tpath);
                                    FILE *pp = popen(cmdsh, "r");
                                    if (pp)
                                    {
                                        char ob[512];
                                        while (fgets(ob, sizeof(ob), pp))
                                        {
                                            size_t l = strlen(ob);
                                            while (l > 0 && ob[l - 1] == '\r')
                                            {
                                                ob[l - 1] = '\0';
                                                l--;
                                            }
                                            net_writeline(cfd, ob);
                                        }
                                        pclose(pp);
                                    }
                                    if (did_chdir)
                                    {
                                        (void)chdir(prev_cwd);
                                    }
                                    unlink(tpath);
                                    free(script);
                                    net_writeline(cfd, "END");
                                    nm_log(cfd, "EXEC", user, fname, "OK", "");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    else if (strcmp(cmd, "DELETE") == 0)
    {
        char fname[128], by[64];
        if (sscanf(line + 6, " %127s %63s", fname, by) < 2)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "DELETE", by, fname, "ERR_BADREQ", "");
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "DELETE", by, fname, "ERR_NOTFOUND", "");
            }
            else if (strcmp(files[i].owner, by) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "DELETE", by, fname, "ERR_NOAUTH", "not_owner");
            }
            else
            {
                char host[128];
                int port = 0;
                const char *ssa = files[i].ss_addr[0] ? files[i].ss_addr : (g_ss_addr ? g_ss_addr : DEFAULT_SS);
                if (sscanf(ssa, "%127[^:]:%d", host, &port) != 2)
                {
                    net_writef(cfd, "ERR %d bad_ss", ERR_UNAVAILABLE);
                    nm_log(cfd, "DELETE", by, fname, "ERR_UNAVAILABLE", "bad_ss");
                }
                else
                {
                    int fd = net_connect(host, port);
                    if (fd < 0)
                    {
                        net_writef(cfd, "ERR %d ss_down", ERR_UNAVAILABLE);
                        nm_log(cfd, "DELETE", by, fname, "ERR_UNAVAILABLE", "ss_down");
                    }
                    else
                    {
                        char tok[256];
                        auth_make_ticket(by, fname, PERM_READ | PERM_WRITE, 30, tok, sizeof(tok));
                        net_writef(fd, "DELETE %s %s", tok, fname);
                        char r[256];
                        int n = net_readline(fd, r, sizeof(r));
                        close(fd);
                        if (n > 0 && strncmp(r, "OK", 2) == 0)
                        {
                            // Replicate delete to replica if assigned
                            if (files[i].replica_addr[0])
                            {
                                char rh[128];
                                int rp = 0;
                                if (sscanf(files[i].replica_addr, "%127[^:]:%d", rh, &rp) == 2)
                                {
                                    int rfd = net_connect(rh, rp);
                                    if (rfd >= 0)
                                    {
                                        net_writef(rfd, "REPL_DELETE %s", fname);
                                        close(rfd);
                                    }
                                }
                            }
                            // Best-effort: remove any pending access requests file for this document
                            char rpath[256];
                            build_request_path(fname, rpath, sizeof(rpath));
                            unlink(rpath);
                            // Update load counters for scheduling
                            ss_load_dec(files[i].ss_addr);
                            if (files[i].replica_addr[0])
                                ss_load_dec(files[i].replica_addr);
                            files[i] = files[file_count - 1];
                            file_count--;
                            index_init();
                            for (int k = 0; k < file_count; k++)
                                index_put_name(files[k].name, k);
                            save_state();
                            sorted_rebuild();
                            net_writef(cfd, "OK");
                            nm_log(cfd, "DELETE", by, fname, "OK", "");
                        }
                        else
                        {
                            net_writef(cfd, "ERR %d ss_fail", ERR_UNAVAILABLE);
                            nm_log(cfd, "DELETE", by, fname, "ERR_UNAVAILABLE", "ss_fail");
                        }
                    }
                }
            }
        }
    }
    else if (strcmp(cmd, "MOVE") == 0)
    {
        char fname[128], folder[256], by[64];
        if (sscanf(line + 4, " %127s %255s %63s", fname, folder, by) < 2)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
            }
            else if (strcmp(files[i].owner, by) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
            }
            else
            {
                // Normalize destination, create intermediate folders if missing
                size_t L = strlen(folder);
                while (L > 0 && folder[L - 1] == '/')
                    folder[--L] = '\0';
                if (!folder[0])
                {
                    net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
                }
                // Create parents similar to CREATEFOLDER
                char work[256];
                snprintf(work, sizeof(work), "%s", folder);
                char *p = work;
                char component[256];
                static char accum[256];
                accum[0] = '\0';
                while (*p)
                {
                    size_t ci = 0;
                    while (p[0] && p[0] != '/')
                    {
                        if (ci + 1 < sizeof(component))
                            component[ci++] = *p;
                        p++;
                    }
                    component[ci] = '\0';
                    if (accum[0] == 0)
                        snprintf(accum, sizeof(accum), "%s", component);
                    else
                    {
                        size_t al = strlen(accum);
                        if (al + 1 + ci + 1 < sizeof(accum))
                        {
                            accum[al] = '/';
                            memcpy(accum + al + 1, component, ci + 1);
                        }
                    }
                    int found = 0;
                    for (int j = 0; j < folder_count; j++)
                    {
                        if (strcmp(folders[j], accum) == 0)
                        {
                            found = 1;
                            break;
                        }
                    }
                    if (!found && folder_count < 256)
                    {
                        snprintf(folders[folder_count++], sizeof(folders[0]), "%s", accum);
                    }
                    if (p[0] == '/')
                        p++;
                }
                char newname[256];
                snprintf(newname, sizeof(newname), "%s/%s", folder, fname);
                // tell SS to rename
                char host[128];
                int port = 0;
                const char *ssa = files[i].ss_addr[0] ? files[i].ss_addr : (g_ss_addr ? g_ss_addr : DEFAULT_SS);
                if (sscanf(ssa, "%127[^:]:%d", host, &port) == 2)
                {
                    int fd = net_connect(host, port);
                    if (fd >= 0)
                    {
                        char tok[256];
                        auth_make_ticket(by, fname, PERM_READ | PERM_WRITE, 30, tok, sizeof(tok));
                        net_writef(fd, "MOVE %s %s %s", tok, fname, newname);
                        char r[256];
                        int n = net_readline(fd, r, sizeof(r));
                        close(fd);
                        if (n > 0 && strncmp(r, "OK", 2) == 0)
                        {
                            // update NM directory
                            index_init();
                            if (strlen(newname) >= sizeof(files[i].name))
                            {
                                net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
                            }
                            else
                            {
                                snprintf(files[i].name, sizeof(files[i].name), "%s", newname);
                                // Replicate move to replica if present
                                if (files[i].replica_addr[0])
                                {
                                    char rh[128];
                                    int rp = 0;
                                    if (sscanf(files[i].replica_addr, "%127[^:]:%d", rh, &rp) == 2)
                                    {
                                        int rfd = net_connect(rh, rp);
                                        if (rfd >= 0)
                                        {
                                            net_writef(rfd, "REPL_MOVE %s %s", fname, newname);
                                            close(rfd);
                                        }
                                    }
                                }
                                for (int k = 0; k < file_count; k++)
                                    index_put_name(files[k].name, k);
                                save_state();
                                sorted_rebuild();
                                net_writef(cfd, "OK");
                            }
                        }
                        else
                        {
                            net_writef(cfd, "ERR %d ss_fail", ERR_UNAVAILABLE);
                        }
                    }
                    else
                    {
                        net_writef(cfd, "ERR %d ss_down", ERR_UNAVAILABLE);
                    }
                }
                else
                {
                    net_writef(cfd, "ERR %d bad_ss", ERR_UNAVAILABLE);
                }
            }
        }
    }
    else if (strcmp(cmd, "MIGRATEREPLICA") == 0)
    {
        // MIGRATEREPLICA <replica_addr>
        // Seeds replica with all existing files + checkpoints; sets each FileRec replica_addr.
        char raddr[128];
        if (sscanf(line + 14, " %127s", raddr) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            int seeded = 0, failures = 0;
            // Set global replica for future creations
            g_replica_addr = raddr;
            for (int i = 0; i < file_count; i++)
            {
                if (files[i].replica_addr[0])
                    continue; // already has replica
                // Fetch raw content from primary SS
                const char *primary = files[i].ss_addr[0] ? files[i].ss_addr : (g_ss_addr ? g_ss_addr : DEFAULT_SS);
                char ph[128];
                int pp = 0;
                if (sscanf(primary, "%127[^:]:%d", ph, &pp) != 2)
                {
                    failures++;
                    continue;
                }
                int pfd = net_connect(ph, pp);
                if (pfd < 0)
                {
                    failures++;
                    continue;
                }
                // GETRAW using owner ticket (read sufficient)
                char tok[256];
                auth_make_ticket(files[i].owner, files[i].name, PERM_READ, 30, tok, sizeof(tok));
                net_writef(pfd, "GETRAW %s %s", tok, files[i].name);
                char rl[256];
                if (net_readline(pfd, rl, sizeof(rl)) <= 0 || strncmp(rl, "OK", 2) != 0)
                {
                    close(pfd);
                    failures++;
                    continue;
                }
                // Accumulate file bytes until END
                size_t cap = 0, len = 0;
                char *buf = NULL;
                char l2[1024];
                while (1)
                {
                    int rr = net_readline(pfd, l2, sizeof(l2));
                    if (rr <= 0)
                        break;
                    if (strncmp(l2, "END", 3) == 0)
                        break;
                    size_t bl = strlen(l2);
                    if (len + bl + 1 > cap)
                    {
                        size_t ncap = cap ? cap * 2 : 4096;
                        while (ncap < len + bl + 1)
                            ncap *= 2;
                        char *nb = realloc(buf, ncap);
                        if (!nb)
                        {
                            free(buf);
                            buf = NULL;
                            break;
                        }
                        buf = nb;
                        cap = ncap;
                    }
                    memcpy(buf + len, l2, bl);
                    len += bl;
                    buf[len] = '\0';
                }
                close(pfd);
                // Create file on replica
                char rh[128];
                int rp = 0;
                if (sscanf(raddr, "%127[^:]:%d", rh, &rp) != 2)
                {
                    if (buf)
                        free(buf);
                    failures++;
                    continue;
                }
                // REPL_CREATE (own connection)
                int rfd = net_connect(rh, rp);
                if (rfd < 0)
                {
                    if (buf)
                        free(buf);
                    failures++;
                    continue;
                }
                net_writef(rfd, "REPL_CREATE %s %s", files[i].owner, files[i].name);
                close(rfd);
                // REPL_PUT (second connection streaming content)
                int rfd_put = net_connect(rh, rp);
                if (rfd_put >= 0)
                {
                    net_writef(rfd_put, "REPL_PUT %s", files[i].name);
                    if (buf && len > 0)
                    {
                        ssize_t wr = write(rfd_put, buf, len);
                        (void)wr;
                    }
                    net_writeline(rfd_put, "");
                    net_writeline(rfd_put, "END");
                    close(rfd_put);
                }
                else
                {
                    failures++;
                }
                if (buf)
                    free(buf);
                // Seed checkpoints
                // For each checkpoint tag we need to fetch snapshot
                // List tags via LISTCHECKPOINTS
                int pfd2 = net_connect(ph, pp);
                if (pfd2 >= 0)
                {
                    auth_make_ticket(files[i].owner, files[i].name, PERM_READ, 30, tok, sizeof(tok));
                    net_writef(pfd2, "LISTCHECKPOINTS %s %s", tok, files[i].name);
                    char head[256];
                    int hn = net_readline(pfd2, head, sizeof(head));
                    if (hn > 0 && strncmp(head, "OK", 2) == 0)
                    {
                        // read count or tags until END
                        while (1)
                        {
                            char cl[256];
                            int cr = net_readline(pfd2, cl, sizeof(cl));
                            if (cr <= 0)
                                break;
                            if (strncmp(cl, "END", 3) == 0)
                                break;
                            // format tag|mtime|size
                            char tag[128];
                            tag[0] = '\0';
                            const char *bar = strchr(cl, '|');
                            if (bar)
                            {
                                size_t tl = (size_t)(bar - cl);
                                if (tl >= sizeof(tag))
                                    tl = sizeof(tag) - 1;
                                memcpy(tag, cl, tl);
                                tag[tl] = '\0';
                            }
                            if (!tag[0])
                                continue;
                            // Fetch checkpoint content
                            int pfd3 = net_connect(ph, pp);
                            if (pfd3 < 0)
                                continue;
                            auth_make_ticket(files[i].owner, files[i].name, PERM_READ, 30, tok, sizeof(tok));
                            net_writef(pfd3, "VIEWCHECKPOINT %s %s %s", tok, files[i].name, tag);
                            char ckHead[256];
                            if (net_readline(pfd3, ckHead, sizeof(ckHead)) > 0 && strncmp(ckHead, "OK", 2) == 0)
                            {
                                // collect body until END
                                size_t ccap = 0, clen = 0;
                                char *cbuf = NULL;
                                char cl2[1024];
                                while (1)
                                {
                                    int r2 = net_readline(pfd3, cl2, sizeof(cl2));
                                    if (r2 <= 0)
                                        break;
                                    if (strncmp(cl2, "END", 3) == 0)
                                        break;
                                    size_t bl = strlen(cl2);
                                    if (clen + bl + 1 > ccap)
                                    {
                                        size_t ncap = ccap ? ccap * 2 : 4096;
                                        while (ncap < clen + bl + 1)
                                            ncap *= 2;
                                        char *nb = realloc(cbuf, ncap);
                                        if (!nb)
                                        {
                                            free(cbuf);
                                            cbuf = NULL;
                                            break;
                                        }
                                        cbuf = nb;
                                        ccap = ncap;
                                    }
                                    memcpy(cbuf + clen, cl2, bl);
                                    clen += bl;
                                    cbuf[clen] = '\0';
                                }
                                // Send checkpoint to replica
                                int rfd2 = net_connect(rh, rp);
                                if (rfd2 >= 0)
                                {
                                    net_writef(rfd2, "REPL_CHECKPOINT %s %s", files[i].name, tag);
                                    if (cbuf && clen > 0)
                                    {
                                        ssize_t wr2 = write(rfd2, cbuf, clen);
                                        (void)wr2;
                                    }
                                    net_writeline(rfd2, "");
                                    net_writeline(rfd2, "END");
                                    close(rfd2);
                                }
                                else
                                {
                                    failures++;
                                }
                                if (cbuf)
                                    free(cbuf);
                            }
                            close(pfd3);
                        }
                    }
                    close(pfd2);
                }
                close(rfd);
                // Update record
                snprintf(files[i].replica_addr, sizeof(files[i].replica_addr), "%s", raddr);
                seeded++;
            }
            save_state();
            sorted_rebuild();
            net_writef(cfd, "OK seeded=%d failures=%d", seeded, failures);
            nm_log(cfd, "MIGRATEREPLICA", NULL, NULL, "OK", "done");
        }
    }
    else if (strcmp(cmd, "ADDACCESS") == 0)
    {
        char flag[4], fname[128], who[64], by[64];
        if (sscanf(line + 9, " %3s %127s %63s %63s", flag, fname, who, by) < 4)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "ADDACCESS", by, fname, "ERR_BADREQ", "");
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "ADDACCESS", by, fname, "ERR_NOTFOUND", "");
            }
            else if (strcmp(files[i].owner, by) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "ADDACCESS", by, fname, "ERR_NOAUTH", "");
            }
            else
            {
                unsigned perms = (strcmp(flag, "-W") == 0) ? (PERM_READ | PERM_WRITE) : PERM_READ;
                unsigned j;
                for (j = 0; j < files[i].acl_count; j++)
                {
                    if (strcmp(files[i].acls[j].user, who) == 0)
                    {
                        files[i].acls[j].perms = perms;
                        break;
                    }
                }
                if (j == files[i].acl_count && j < 64)
                {
                    snprintf(files[i].acls[j].user, sizeof(files[i].acls[j].user), "%s", who);
                    files[i].acls[j].perms = perms;
                    files[i].acl_count++;
                }
                save_state();
                net_writef(cfd, "OK");
                nm_log(cfd, "ADDACCESS", by, fname, "OK", who);
            }
        }
    }
    else if (strcmp(cmd, "REMACCESS") == 0)
    {
        char fname[128], who[64], by[64];
        if (sscanf(line + 9, " %127s %63s %63s", fname, who, by) < 3)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "REMACCESS", by, fname, "ERR_BADREQ", "");
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "REMACCESS", by, fname, "ERR_NOTFOUND", "");
            }
            else if (strcmp(files[i].owner, by) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "REMACCESS", by, fname, "ERR_NOAUTH", "");
            }
            else
            {
                for (unsigned j = 0; j < files[i].acl_count; j++)
                {
                    if (strcmp(files[i].acls[j].user, who) == 0)
                    {
                        files[i].acls[j] = files[i].acls[files[i].acl_count - 1];
                        files[i].acl_count--;
                        break;
                    }
                }
                save_state();
                net_writef(cfd, "OK");
                nm_log(cfd, "REMACCESS", by, fname, "OK", who);
            }
        }
    }
    else if (strcmp(cmd, "REQACCESS") == 0)
    {
        char fname[128], perm[4], who[64];
        if (sscanf(line + 9, " %127s %3s %63s", fname, perm, who) < 3)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "REQACCESS", who, fname, "ERR_BADREQ", "parse");
        }
        else
        {
            ensure_dir("nm_data/requests");
            char path[256];
            build_request_path(fname, path, sizeof(path));
            // Deduplicate: if same user+perm already requested for this file, ignore.
            bool exists = false;
            FILE *check = fopen(path, "r");
            if (check)
            {
                char u[64], p[8];
                while (fscanf(check, "%63s %7s", u, p) == 2)
                {
                    if (strcmp(u, who) == 0 && strcmp(p, perm) == 0)
                    {
                        exists = true;
                        break;
                    }
                }
                fclose(check);
            }
            if (!exists)
            {
                FILE *rf = fopen(path, "a");
                if (rf)
                {
                    fprintf(rf, "%s %s\n", who, perm);
                    fclose(rf);
                }
            }
            net_writef(cfd, "OK");
            nm_log(cfd, "REQACCESS", who, fname, "OK", perm);
        }
    }
    else if (strcmp(cmd, "VIEWREQUESTS") == 0)
    {
        char owner[64];
        if (sscanf(line + 12, " %63s", owner) < 1)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
        else
        {
            net_writef(cfd, "OK");
            for (int i = 0; i < file_count; i++)
            {
                if (strcmp(files[i].owner, owner) == 0)
                {
                    char path[256];
                    build_request_path(files[i].name, path, sizeof(path));
                    FILE *rf = fopen(path, "r");
                    if (rf)
                    {
                        char u[64], p[8];
                        while (fscanf(rf, "%63s %7s", u, p) == 2)
                        {
                            net_writef(cfd, "%s %s %s", files[i].name, u, p);
                        }
                        fclose(rf);
                    }
                }
            }
            net_writeline(cfd, "END");
            nm_log(cfd, "VIEWREQUESTS", owner, NULL, "OK", "");
        }
    }
    else if (strcmp(cmd, "APPROVE") == 0)
    {
        char fname[128], who[64], by[64], flag[4];
        if (sscanf(line + 7, " %127s %63s %63s %3s", fname, who, by, flag) < 3)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "APPROVE", by, fname, "ERR_BADREQ", "parse");
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "APPROVE", by, fname, "ERR_NOTFOUND", "");
            }
            else if (strcmp(files[i].owner, by) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "APPROVE", by, fname, "ERR_NOAUTH", "not_owner");
            }
            else
            {
                unsigned perms = (strcmp(flag, "-W") == 0) ? (PERM_READ | PERM_WRITE) : PERM_READ;
                unsigned j;
                for (j = 0; j < files[i].acl_count; j++)
                {
                    if (strcmp(files[i].acls[j].user, who) == 0)
                    {
                        files[i].acls[j].perms = perms;
                        break;
                    }
                }
                if (j == files[i].acl_count && j < 64)
                {
                    snprintf(files[i].acls[j].user, sizeof(files[i].acls[j].user), "%s", who);
                    files[i].acls[j].perms = perms;
                    files[i].acl_count++;
                }
                char path[256];
                build_request_path(fname, path, sizeof(path));
                FILE *rf = fopen(path, "r");
                char tmp[256];
                size_t plen = strlen(path);
                snprintf(tmp, sizeof(tmp), "%s", path);
                if (plen + 4 < sizeof(tmp))
                    strncat(tmp, ".tmp", sizeof(tmp) - strlen(tmp) - 1);
                FILE *wf = NULL;
                if (rf)
                {
                    wf = fopen(tmp, "w");
                    char u[64], p[8];
                    while (fscanf(rf, "%63s %7s", u, p) == 2)
                    {
                        if (strcmp(u, who) != 0)
                            fprintf(wf, "%s %s\n", u, p);
                    }
                    fclose(rf);
                    if (wf)
                    {
                        fclose(wf);
                        rename(tmp, path);
                    }
                }
                save_state();
                net_writef(cfd, "OK");
                nm_log(cfd, "APPROVE", by, fname, "OK", who);
            }
        }
    }
    else if (strcmp(cmd, "DENY") == 0)
    {
        char fname[128], who[64], by[64];
        if (sscanf(line + 4, " %127s %63s %63s", fname, who, by) < 3)
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            nm_log(cfd, "DENY", by, fname, "ERR_BADREQ", "parse");
        }
        else
        {
            int i = dir_find_file(fname);
            if (i < 0)
            {
                net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                nm_log(cfd, "DENY", by, fname, "ERR_NOTFOUND", "");
            }
            else if (strcmp(files[i].owner, by) != 0)
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                nm_log(cfd, "DENY", by, fname, "ERR_NOAUTH", "not_owner");
            }
            else
            {
                char path[256];
                build_request_path(fname, path, sizeof(path));
                FILE *rf = fopen(path, "r");
                char tmp[256];
                size_t plen = strlen(path);
                snprintf(tmp, sizeof(tmp), "%s", path);
                if (plen + 4 < sizeof(tmp))
                    strncat(tmp, ".tmp", sizeof(tmp) - strlen(tmp) - 1);
                FILE *wf = NULL;
                if (rf)
                {
                    wf = fopen(tmp, "w");
                    char u[64], p[8];
                    while (fscanf(rf, "%63s %7s", u, p) == 2)
                    {
                        if (strcmp(u, who) != 0)
                            fprintf(wf, "%s %s\n", u, p);
                    }
                    fclose(rf);
                    if (wf)
                    {
                        fclose(wf);
                        rename(tmp, path);
                    }
                }
                net_writef(cfd, "OK");
                nm_log(cfd, "DENY", by, fname, "OK", who);
            }
        }
    }
    else
    {
        net_writef(cfd, "ERR %d unknown", ERR_BADREQ);
    }
    close(cfd);
    g_req_start_ms = 0;
}
static void handle_json(int cfd)
{
    char jbuf[4096];
    size_t jlen = 0;
    if (recv_json_frame(cfd, jbuf, sizeof(jbuf) - 1, &jlen) == 0)
    {
        jbuf[jlen] = '\0';
        if (strstr(jbuf, "\"type\":\"SS_REGISTER\""))
        {
            int dataPort = 0;
            const char *p = strstr(jbuf, "ssDataPort");
            if (p)
            {
                while (*p && *p != ':')
                    p++;
                if (*p == ':')
                    p++;
                dataPort = atoi(p);
            }
            char ip[64] = "127.0.0.1";
            const char *q = strstr(jbuf, "\"ip\"");
            if (q)
            {
                while (*q && *q != ':')
                    q++;
                if (*q == ':')
                {
                    q++;
                    while (*q == ' ' || *q == '\"')
                        q++;
                    int k = 0;
                    while (*q && *q != '\"' && *q != ',' && k < 63)
                    {
                        ip[k++] = *q++;
                    }
                    ip[k] = '\0';
                }
            }
            char files_csv[2048] = "";
            const char *f = strstr(jbuf, "\"files\"");
            if (f)
            {
                while (*f && *f != ':')
                    f++;
                if (*f == ':')
                {
                    f++;
                    while (*f == ' ')
                        f++;
                    if (*f == '\"')
                    {
                        f++;
                        int k = 0;
                        while (*f && *f != '"' && k < (int)sizeof(files_csv) - 1)
                        {
                            files_csv[k++] = *f++;
                        }
                        files_csv[k] = '\0';
                    }
                }
            }
            static char addr[128];
            if (dataPort > 0)
            {
                snprintf(addr, sizeof(addr), "%s:%d", ip, dataPort);
                // Do not override global default primary (g_ss_addr) on every registration.
                // Just record SS in registry for observability and recovery.
                nm_registry_register(addr, files_csv);
            }
            const char *ok = "{\"type\":\"OK\"}";
            send_json_frame(cfd, ok, strlen(ok));
            // Best-effort recovery sync: ensure newly registered SS has all files
            if (dataPort > 0)
            {
                nm_recover_sync(addr, cfd);
            }
        }
        else if (strstr(jbuf, "\"type\":\"REGISTER_CLIENT\""))
        {
            char u[64] = "", ip[64] = "127.0.0.1";
            int cport = 0;
            const char *p = strstr(jbuf, "\"username\"");
            if (p)
            {
                while (*p && *p != ':')
                    p++;
                if (*p == ':')
                {
                    p++;
                    while (*p == ' ' || *p == '\"')
                        p++;
                    int k = 0;
                    while (*p && *p != '\"' && k < 63)
                    {
                        u[k++] = *p++;
                    }
                    u[k] = '\0';
                }
            }
            const char *q = strstr(jbuf, "\"ip\"");
            if (q)
            {
                while (*q && *q != ':')
                    q++;
                if (*q == ':')
                {
                    q++;
                    while (*q == ' ' || *q == '\"')
                        q++;
                    int k = 0;
                    while (*q && *q != '\"' && k < 63)
                    {
                        ip[k++] = *q++;
                    }
                    ip[k] = '\0';
                }
            }
            const char *r = strstr(jbuf, "client_port");
            if (r)
            {
                while (*r && *r != ':')
                    r++;
                if (*r == ':')
                    r++;
                cport = atoi(r);
            }
            if (u[0])
            {
                int seen = -1;
                for (int i = 0; i < client_count; i++)
                {
                    if (strcmp(clients[i].user, u) == 0)
                    {
                        seen = i;
                        break;
                    }
                }
                if (seen < 0 && client_count < 256)
                {
                    seen = client_count++;
                    snprintf(clients[seen].user, sizeof(clients[seen].user), "%s", u);
                }
                snprintf(clients[seen].ip, sizeof(clients[seen].ip), "%s", ip);
                clients[seen].port = cport;
                if (user_find(u) < 0 && user_count < 256)
                {
                    snprintf(users[user_count++].user, sizeof(users[0].user), "%s", u);
                }
                // Ensure SS assignment exists for this user
                const char *pri = NULL, *rep = NULL;
                if (user_ss_get(u, &pri, &rep) != 0 || !pri || !*pri)
                {
                    char pbuf[128] = "", rbuf[128] = "";
                    choose_two_least_loaded(pbuf, rbuf);
                    user_ss_set(u, pbuf, rbuf);
                    nm_log(-1, "ASSIGN_SS", u, NULL, "OK", rbuf[0] ? "primary+replica" : "primary_only");
                }
            }
            const char *ok = "{\"status\":\"OK\"}";
            send_json_frame(cfd, ok, strlen(ok));
        }
        else if (strstr(jbuf, "\"type\":\"LIST_CLIENTS\""))
        {
            // Minimal JSON response with count only
            const char *ok = "{\"status\":\"OK\"}";
            send_json_frame(cfd, ok, strlen(ok));
        }
    }
    close(cfd);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    int port = 9000;
    if (argc > 1)
        port = atoi(argv[1]);
    const char *env = getenv("SS_ADDR");
    g_ss_addr = (env && *env) ? env : DEFAULT_SS;
    const char *rep = getenv("REPLICA_ADDR");
    g_replica_addr = (rep && *rep) ? rep : NULL;
    srand((unsigned)time(NULL));
    ensure_dir("nm_data");
    index_init();
    load_state();
    search_init();
    int lfd = net_listen("0.0.0.0", port);
    int jfd = net_listen("0.0.0.0", port + 1);
    if (lfd < 0)
    {
        perror("listen");
        return 1;
    }
    printf("[NM] listening on %d (json:%d), SS=%s\n", port, port + 1, g_ss_addr);
    while (1)
    {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        int maxfd = lfd;
        if (jfd >= 0)
        {
            FD_SET(jfd, &rfds);
            if (jfd > maxfd)
                maxfd = jfd;
        }
        int r = select(maxfd + 1, &rfds, NULL, NULL, NULL);
        if (r < 0)
            continue;
        if (FD_ISSET(lfd, &rfds))
        {
            int cfd = net_accept(lfd);
            if (cfd >= 0)
            {
                ss_health_tick();
                handle_client(cfd);
            }
        }
        if (jfd >= 0 && FD_ISSET(jfd, &rfds))
        {
            int c = net_accept(jfd);
            if (c >= 0)
            {
                ss_health_tick();
                handle_json(c);
            }
        }
    }
    return 0;
}

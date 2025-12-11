// Storage Server implementation: line-based protocol on port 9100
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <signal.h>
#include <pthread.h>
#include <sys/stat.h>
#include <stdint.h>
#include <dirent.h>
#include <stdbool.h>

#include "net.h"
#include "fsutil.h"
#include "net_proto.h"
#include "../common/tokenizer.h"
#include "auth.h"
#include "errors.h"

static const char *ROOT = "ss_data";
static char g_replica_addr[128] = "";
static int g_legacy_repl = 0; // if 1, use SS-driven replication; default NM-driven
static char g_self_addr[128] = "127.0.0.1:9100";
static int g_nm_port = 9000;

// -------- Asynchronous replication (fire-and-forget) --------
typedef enum
{
    REPL_PUT = 1,
    REPL_DELETE = 2,
    REPL_MOVE = 3,
    REPL_CREATE = 4,
    REPL_CHECKPOINT = 5
} ReplType;
typedef struct
{
    ReplType type;
    char a[128];
    char b[128];
} ReplJob;

// Forward declarations needed before repl_worker
static void mk_paths(const char *fname, char *p_file, size_t pf, char *p_meta, size_t pm, char *p_undo, size_t pu);
static void mk_checkpoint_path(const char *fname, const char *tag, char *out, size_t n);

static void *repl_worker(void *arg)
{
    ReplJob *job = (ReplJob *)arg;
    if (!g_replica_addr[0])
    {
        free(job);
        return NULL;
    }
    char host[128];
    int port = 0;
    if (sscanf(g_replica_addr, "%127[^:]:%d", host, &port) != 2)
    {
        free(job);
        return NULL;
    }
    int fd = net_connect(host, port);
    if (fd < 0)
    {
        free(job);
        return NULL;
    }
    if (job->type == REPL_PUT)
    {
        char pf[256], pm[256], pu[256];
        mk_paths(job->a, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
        char *txt = NULL;
        size_t n = 0;
        if (read_entire_file(pf, &txt, &n) < 0)
        {
            txt = strdup("");
            n = 0;
        }
        net_writef(fd, "REPL_PUT %s", job->a);
        if (n > 0)
        {
            ssize_t wr = write(fd, txt, n);
            (void)wr;
        }
        net_writeline(fd, "");
        net_writeline(fd, "END");
        if (txt)
            free(txt);
    }
    else if (job->type == REPL_DELETE)
    {
        net_writef(fd, "REPL_DELETE %s", job->a);
    }
    else if (job->type == REPL_MOVE)
    {
        net_writef(fd, "REPL_MOVE %s %s", job->a, job->b);
    }
    else if (job->type == REPL_CREATE)
    {
        net_writef(fd, "REPL_CREATE %s %s", job->a, job->b);
    }
    else if (job->type == REPL_CHECKPOINT)
    {
        // job->a = fname, job->b = tag
        char cp[512];
        mk_checkpoint_path(job->a, job->b, cp, sizeof(cp));
        char *txt = NULL;
        size_t n = 0;
        if (read_entire_file(cp, &txt, &n) < 0)
        {
            txt = strdup("");
            n = 0;
        }
        net_writef(fd, "REPL_CHECKPOINT %s %s", job->a, job->b);
        if (n > 0)
        {
            ssize_t wr = write(fd, txt, n);
            (void)wr;
        }
        net_writeline(fd, "");
        net_writeline(fd, "END");
        if (txt)
            free(txt);
    }
    // Do not wait for ack; just best-effort fire-and-forget
    close(fd);
    free(job);
    return NULL;
}

// -------- Per-file sentence locks and commit serialization --------
typedef struct
{
    int in_use;
    char owner[64];
} SentLock;
typedef struct FileLocks
{
    char file[128];
    pthread_mutex_t mu;        // protects locks array
    pthread_mutex_t commit_mu; // serializes commits for this file
    size_t nlocks;
    SentLock *locks; // per-sentence locks
    struct FileLocks *next;
} FileLocks;

static pthread_mutex_t g_files_mu = PTHREAD_MUTEX_INITIALIZER;
static FileLocks *g_files = NULL;

static FileLocks *get_file_locks(const char *fname, size_t need_slots)
{
    pthread_mutex_lock(&g_files_mu);
    FileLocks *p = g_files;
    while (p)
    {
        if (strcmp(p->file, fname) == 0)
            break;
        p = p->next;
    }
    if (!p)
    {
        p = (FileLocks *)calloc(1, sizeof(FileLocks));
        snprintf(p->file, sizeof(p->file), "%s", fname);
        pthread_mutex_init(&p->mu, NULL);
        pthread_mutex_init(&p->commit_mu, NULL);
        p->nlocks = 0;
        p->locks = NULL;
        p->next = g_files;
        g_files = p;
    }
    pthread_mutex_unlock(&g_files_mu);
    pthread_mutex_lock(&p->mu);
    if (need_slots > p->nlocks)
    {
        size_t old = p->nlocks;
        size_t nn = need_slots;
        SentLock *nl = (SentLock *)realloc(p->locks, sizeof(SentLock) * nn);
        if (nl)
        {
            p->locks = nl;
            for (size_t i = old; i < nn; i++)
            {
                p->locks[i].in_use = 0;
                p->locks[i].owner[0] = '\0';
            }
            p->nlocks = nn;
        }
    }
    pthread_mutex_unlock(&p->mu);
    return p;
}

static int try_lock_sentence(FileLocks *fl, size_t idx, const char *user)
{
    int ok = 0;
    pthread_mutex_lock(&fl->mu);
    if (idx >= fl->nlocks)
    {
        size_t nn = idx + 1;
        SentLock *nl = (SentLock *)realloc(fl->locks, sizeof(SentLock) * nn);
        if (nl)
        {
            size_t old = fl->nlocks;
            fl->locks = nl;
            for (size_t i = old; i < nn; i++)
            {
                fl->locks[i].in_use = 0;
                fl->locks[i].owner[0] = '\0';
            }
            fl->nlocks = nn;
        }
    }
    if (idx < fl->nlocks && !fl->locks[idx].in_use)
    {
        fl->locks[idx].in_use = 1;
        snprintf(fl->locks[idx].owner, sizeof(fl->locks[idx].owner), "%s", user ? user : "-");
        ok = 1;
    }
    pthread_mutex_unlock(&fl->mu);
    return ok;
}

static void unlock_sentence(FileLocks *fl, size_t idx)
{
    pthread_mutex_lock(&fl->mu);
    if (idx < fl->nlocks)
    {
        fl->locks[idx].in_use = 0;
        fl->locks[idx].owner[0] = '\0';
    }
    pthread_mutex_unlock(&fl->mu);
}

// Join words of a sentence into a single string (malloc'd)
static char *sentence_text(const Sentence *s)
{
    size_t cap = 16, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    buf[0] = '\0';
    for (size_t w = 0; w < s->count; w++)
    {
        const char *word = s->words[w];
        size_t wl = strlen(word);
        if (len + (len ? 1 : 0) + wl + 1 > cap)
        {
            while (len + (len ? 1 : 0) + wl + 1 > cap)
                cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb)
            {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        if (len)
            buf[len++] = ' ';
        memcpy(buf + len, word, wl);
        len += wl;
        buf[len] = '\0';
    }
    return buf;
}

// Build text for sentences [from, to) into one malloc'd string (sentences separated by single space)
static char *block_text(const Doc *doc, size_t from, size_t to)
{
    if (to < from)
        to = from;
    size_t cap = 32, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    buf[0] = '\0';
    for (size_t i = from; i < to; i++)
    {
        char *st = sentence_text(&doc->sentences[i]);
        if (!st)
        {
            free(buf);
            return NULL;
        }
        size_t sl = strlen(st);
        if (len + (len ? 1 : 0) + sl + 1 > cap)
        {
            while (len + (len ? 1 : 0) + sl + 1 > cap)
                cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb)
            {
                free(buf);
                free(st);
                return NULL;
            }
            buf = nb;
        }
        if (len)
            buf[len++] = '\n'; // separate sentences as new lines for better EXEC semantics
        memcpy(buf + len, st, sl);
        len += sl;
        buf[len] = '\0';
        free(st);
    }
    return buf;
}

// static int str_eq(const char *a, const char *b){ return a && b && strcmp(a,b)==0; }

// Find first sentence index >=start whose text equals target; returns -1 if not found
static long find_sentence_by_text(const Doc *doc, size_t start, const char *target)
{
    if (!target || !*target)
        return -1;
    for (size_t i = start; i < doc->count; i++)
    {
        char *st = sentence_text(&doc->sentences[i]);
        int eq = (st && strcmp(st, target) == 0);
        free(st);
        if (eq)
            return (long)i;
    }
    return -1;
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
static void ss_log(int fd, const char *op, const char *user, const char *file, const char *status, const char *details)
{
    char peer[64];
    char local[64];
    peer_str(fd, peer, sizeof(peer));
    local_str(fd, local, sizeof(local));
    long ts = time(NULL);
    fprintf(stderr, "{\"ts\":%ld,\"component\":\"SS\",\"peer\":\"%s\",\"local\":\"%s\",\"user\":\"%s\",\"op\":\"%s\",\"file\":\"%s\",\"status\":\"%s\",\"details\":\"%s\"}\n", ts, peer, local, user ? user : "-", op ? op : "-", file ? file : "-", status ? status : "-", details ? details : "-");
}

static void mk_paths(const char *fname, char *p_file, size_t pf, char *p_meta, size_t pm, char *p_undo, size_t pu)
{
    snprintf(p_file, pf, "%s/files/%s.txt", ROOT, fname);
    snprintf(p_meta, pm, "%s/meta/%s.meta", ROOT, fname);
    snprintf(p_undo, pu, "%s/undo/%s.undo", ROOT, fname);
}

static void mk_checkpoint_path(const char *fname, const char *tag, char *out, size_t n)
{
    snprintf(out, n, "%s/checkpoints/%s/%s.chk", ROOT, fname, tag ? tag : "snap");
}

static int replicate_put(const char *fname)
{
    if (!g_legacy_repl || !g_replica_addr[0])
        return 0;
    ReplJob *j = (ReplJob *)calloc(1, sizeof(ReplJob));
    if (!j)
        return -1;
    j->type = REPL_PUT;
    snprintf(j->a, sizeof(j->a), "%s", fname);
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, repl_worker, j) != 0)
    {
        free(j);
    }
    pthread_attr_destroy(&at);
    return 0;
}
static int replicate_delete(const char *fname)
{
    if (!g_legacy_repl || !g_replica_addr[0])
        return 0;
    ReplJob *j = (ReplJob *)calloc(1, sizeof(ReplJob));
    if (!j)
        return -1;
    j->type = REPL_DELETE;
    snprintf(j->a, sizeof(j->a), "%s", fname);
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, repl_worker, j) != 0)
    {
        free(j);
    }
    pthread_attr_destroy(&at);
    return 0;
}
static int replicate_move(const char *oldn, const char *newn)
{
    if (!g_legacy_repl || !g_replica_addr[0])
        return 0;
    ReplJob *j = (ReplJob *)calloc(1, sizeof(ReplJob));
    if (!j)
        return -1;
    j->type = REPL_MOVE;
    snprintf(j->a, sizeof(j->a), "%s", oldn);
    snprintf(j->b, sizeof(j->b), "%s", newn);
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, repl_worker, j) != 0)
    {
        free(j);
    }
    pthread_attr_destroy(&at);
    return 0;
}
static int replicate_create(const char *owner, const char *fname)
{
    if (!g_legacy_repl || !g_replica_addr[0])
        return 0;
    ReplJob *j = (ReplJob *)calloc(1, sizeof(ReplJob));
    if (!j)
        return -1;
    j->type = REPL_CREATE;
    snprintf(j->a, sizeof(j->a), "%s", owner ? owner : "-");
    snprintf(j->b, sizeof(j->b), "%s", fname);
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, repl_worker, j) != 0)
    {
        free(j);
    }
    pthread_attr_destroy(&at);
    return 0;
}
static int replicate_checkpoint(const char *fname, const char *tag)
{
    if (!g_legacy_repl || !g_replica_addr[0])
        return 0;
    ReplJob *j = (ReplJob *)calloc(1, sizeof(ReplJob));
    if (!j)
        return -1;
    j->type = REPL_CHECKPOINT;
    snprintf(j->a, sizeof(j->a), "%s", fname);
    snprintf(j->b, sizeof(j->b), "%s", tag ? tag : "snap");
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, repl_worker, j) != 0)
    {
        free(j);
    }
    pthread_attr_destroy(&at);
    return 0;
}

// Notify NM that a file has changed so NM can replicate to the user's other SS
typedef struct
{
    char user[64];
    char file[128];
    char self[128];
    char op[32];
} NotifyJob;
static void *notify_worker(void *arg)
{
    NotifyJob *nj = (NotifyJob *)arg;
    int fd = net_connect("127.0.0.1", g_nm_port);
    if (fd >= 0)
    {
        net_writef(fd, "CHANGED %s %s %s %s", nj->user, nj->file, nj->self, nj->op);
        close(fd);
    }
    free(nj);
    return NULL;
}
static void notify_nm_changed(const char *user, const char *fname, const char *op)
{
    NotifyJob *nj = (NotifyJob *)calloc(1, sizeof(NotifyJob));
    if (!nj)
        return;
    snprintf(nj->user, sizeof(nj->user), "%s", user ? user : "-");
    snprintf(nj->file, sizeof(nj->file), "%s", fname ? fname : "-");
    snprintf(nj->self, sizeof(nj->self), "%s", g_self_addr);
    snprintf(nj->op, sizeof(nj->op), "%s", op ? op : "PUT");
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &at, notify_worker, nj) != 0)
    {
        free(nj);
    }
    pthread_attr_destroy(&at);
}

static int write_meta(const char *fname, const char *owner)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    ensure_dir("ss_data/meta");
    char buf[512];
    time_t now = time(NULL);
    // Initialize version=1 for new files
    int n = snprintf(buf, sizeof(buf), "owner=%s\ncreated=%ld\nmodified=%ld\nlast_access=%ld\nversion=%d\n",
                     owner ? owner : "-", (long)now, (long)now, (long)now, 1);
    return atomic_write_file(pm, buf, (size_t)n);
}

static void update_meta_time(const char *fname, const char *key)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pm, &txt, &n) < 0)
        return;
    char out[1024];
    out[0] = '\0';
    size_t len = 0;
    time_t now = time(NULL);
    char line[256];
    const char *p = txt;
    while (*p)
    {
        size_t k = 0;
        while (p[k] && p[k] != '\n')
            k++;
        size_t copy = k;
        if (p[k] == '\n')
            k++;
        if (strncmp(p, key, strlen(key)) == 0)
        {
            copy = (size_t)snprintf(line, sizeof(line), "%s=%ld\n", key, (long)now);
            if (len + copy < sizeof(out))
            {
                memcpy(out + len, line, copy);
                len += copy;
            }
        }
        else
        {
            if (len + copy < sizeof(out))
            {
                memcpy(out + len, p, copy);
                len += copy;
            }
        }
        p += k;
    }
    atomic_write_file(pm, out, len);
    free(txt);
}

static void update_meta_kv(const char *fname, const char *key, const char *value)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pm, &txt, &n) < 0)
        return;
    char out[1024];
    out[0] = '\0';
    size_t len = 0;
    int found = 0;
    char line[256];
    const char *p = txt;
    while (*p)
    {
        size_t k = 0;
        while (p[k] && p[k] != '\n')
            k++;
        size_t copy = k;
        if (p[k] == '\n')
            k++;
        if (strncmp(p, key, strlen(key)) == 0)
        {
            int w = snprintf(line, sizeof(line), "%s=%s\n", key, value ? value : "-");
            if (len + (size_t)w < sizeof(out))
            {
                memcpy(out + len, line, (size_t)w);
                len += (size_t)w;
            }
            found = 1;
        }
        else
        {
            if (len + copy < sizeof(out))
            {
                memcpy(out + len, p, copy);
                len += copy;
            }
        }
        p += k;
    }
    if (!found)
    {
        int w = snprintf(line, sizeof(line), "%s=%s\n", key, value ? value : "-");
        if (len + (size_t)w < sizeof(out))
        {
            memcpy(out + len, line, (size_t)w);
            len += (size_t)w;
        }
    }
    atomic_write_file(pm, out, len);
    free(txt);
}

// --- Meta version helpers ---
static long get_meta_version(const char *fname)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    long ver = 0;
    if (read_entire_file(pm, &txt, &n) == 0 && txt)
    {
        const char *pv = strstr(txt, "version=");
        if (pv)
        {
            ver = atol(pv + 8);
        }
    }
    if (txt)
        free(txt);
    return ver;
}

static void set_meta_version(const char *fname, long ver)
{
    char vbuf[32];
    snprintf(vbuf, sizeof(vbuf), "%ld", ver);
    update_meta_kv(fname, "version", vbuf);
}

static void increment_meta_version(const char *fname)
{
    long v = get_meta_version(fname);
    if (v <= 0)
        v = 1;
    else
        v++;
    set_meta_version(fname, v);
}

static int file_exists(const char *path) { return access(path, F_OK) == 0; }

static int cmd_CREATE(int cfd, const char *owner, const char *fname)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    ensure_dir("ss_data/files");
    ensure_dir("ss_data/undo");
    if (file_exists(pf))
    {
        net_writef(cfd, "ERR %d exists", ERR_CONFLICT);
        ss_log(cfd, "CREATE", owner, fname, "ERR_CONFLICT", "exists");
        return 0;
    }
    if (atomic_write_file(pf, "", 0) < 0)
    {
        net_writef(cfd, "ERR %d io", ERR_INTERNAL);
        return 0;
    }
    write_meta(fname, owner);
    net_writef(cfd, "OK");
    ss_log(cfd, "CREATE", owner, fname, "OK", "");
    replicate_create(owner, fname);
    return 0;
}

static int send_file_content(int cfd, const char *fname, const char *user)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pf, &txt, &n) < 0)
    {
        net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
        ss_log(cfd, "READ", user, fname, "ERR_NOTFOUND", "");
        return 0;
    }
    // Reconstruct without auto-punctuation: join sentences with single spaces only.
    Doc d;
    if (doc_from_text(txt, &d) < 0)
    {
        free(txt);
        net_writef(cfd, "ERR %d parse", ERR_INTERNAL);
        return 0;
    }
    size_t total = 0;
    for (size_t i = 0; i < d.count; i++)
    {
        char *st = sentence_text(&d.sentences[i]);
        if (!st)
            continue;
        total += strlen(st) + 1;
        free(st);
    }
    char *norm = (char *)malloc(total + 1);
    if (!norm)
    {
        doc_free(&d);
        free(txt);
        net_writef(cfd, "ERR %d mem", ERR_INTERNAL);
        return 0;
    }
    norm[0] = '\0';
    for (size_t i = 0; i < d.count; i++)
    {
        char *st = sentence_text(&d.sentences[i]);
        if (!st)
            st = strdup("");
        strcat(norm, st);
        free(st);
        if (i + 1 < d.count)
            strcat(norm, " ");
    }
    net_writef(cfd, "OK");
    if (norm[0])
    {
        ssize_t wr = write(cfd, norm, strlen(norm));
        (void)wr;
    }
    net_writeline(cfd, "");
    net_writeline(cfd, "END");
    update_meta_time(fname, "last_access");
    if (user)
        update_meta_kv(fname, "last_access_user", user);
    doc_free(&d);
    free(txt);
    free(norm);
    ss_log(cfd, "READ", user, fname, "OK", "");
    return 0;
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int cmd_STREAM(int cfd, const char *fname, const char *user)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pf, &txt, &n) < 0)
    {
        net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
        ss_log(cfd, "STREAM", user, fname, "ERR_NOTFOUND", "");
        return 0;
    }
    Doc d;
    if (doc_from_text(txt, &d) < 0)
    {
        free(txt);
        net_writef(cfd, "ERR %d parse", ERR_INTERNAL);
        return 0;
    }
    net_writef(cfd, "OK");
    for (size_t s = 0; s < d.count; s++)
    {
        for (size_t w = 0; w < d.sentences[s].count; w++)
        {
            net_writef(cfd, "%s", d.sentences[s].words[w]);
            sleep_ms(100);
        }
    }
    net_writeline(cfd, "STOP");
    update_meta_time(fname, "last_access");
    if (user)
        update_meta_kv(fname, "last_access_user", user);
    doc_free(&d);
    free(txt);
    ss_log(cfd, "STREAM", user, fname, "OK", "");
    return 0;
}

static int cmd_UNDO(int cfd, const char *fname, const char *user)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *snap = NULL;
    size_t n = 0;
    if (read_entire_file(pu, &snap, &n) < 0)
    {
        net_writef(cfd, "ERR %d no_undo", ERR_BADREQ);
        ss_log(cfd, "UNDO", user, fname, "ERR_BADREQ", "no_undo");
        return 0;
    }
    if (atomic_write_file(pf, snap, n) < 0)
    {
        free(snap);
        net_writef(cfd, "ERR %d io", ERR_INTERNAL);
        return 0;
    }
    net_writef(cfd, "OK");
    ss_log(cfd, "UNDO", user, fname, "OK", "");
    free(snap);
    return 0;
}

static int cmd_INFO(int cfd, const char *fname, const char *user)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pf, &txt, &n) < 0)
    {
        net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
        ss_log(cfd, "INFO", user, fname, "ERR_NOTFOUND", "");
        return 0;
    }
    Doc d;
    doc_from_text(txt, &d);
    size_t words = 0;
    for (size_t s = 0; s < d.count; s++)
        words += d.sentences[s].count;
    // Read meta (robust to missing newlines by scanning for known keys)
    char *meta = NULL;
    size_t mn = 0;
    time_t created = 0, modified = 0, last_access = 0;
    char owner[128] = "-";
    if (read_entire_file(pm, &meta, &mn) == 0 && meta)
    {
        // owner
        const char *pown = strstr(meta, "owner=");
        if (pown)
        {
            const char *v = pown + 6;
            const char *end = strchr(v, '\n');
            // if no newline, stop at next key or end-of-string
            const char *c1 = strstr(v, "created=");
            const char *c2 = strstr(v, "modified=");
            const char *c3 = strstr(v, "last_access=");
            const char *next = NULL;
            if (c1 && (!next || c1 < next))
                next = c1;
            if (c2 && (!next || c2 < next))
                next = c2;
            if (c3 && (!next || c3 < next))
                next = c3;
            if (!end || (next && next < end))
                end = next;
            size_t k = (end && end > v) ? (size_t)(end - v) : strlen(v);
            if (k >= sizeof(owner))
            {
                k = sizeof(owner) - 1;
            }
            memcpy(owner, v, k);
            owner[k] = '\0';
        }
        const char *pcr = strstr(meta, "created=");
        if (pcr)
            created = (time_t)atol(pcr + 8);
        const char *pmo = strstr(meta, "modified=");
        if (pmo)
            modified = (time_t)atol(pmo + 9);
        const char *pla = strstr(meta, "last_access=");
        if (pla)
            last_access = (time_t)atol(pla + 12);
    }
    // Emit extended INFO line (include last_access_user and version if present)
    char access_user[128] = "-";
    if (meta)
    {
        const char *pu = strstr(meta, "last_access_user=");
        if (pu)
        {
            pu += 17;
            const char *e = strchr(pu, '\n');
            size_t k = e ? (size_t)(e - pu) : strlen(pu);
            if (k >= sizeof(access_user))
                k = sizeof(access_user) - 1;
            memcpy(access_user, pu, k);
            access_user[k] = '\0';
        }
    }
    long ver = get_meta_version(fname);
    net_writef(cfd, "OK %zu_sentences %zu_words %zu_chars created=%ld modified=%ld access=%ld owner=%s access_user=%s version=%ld",
               d.count, words, n, (long)created, (long)modified, (long)last_access, owner, access_user, ver);
    ss_log(cfd, "INFO", user, fname, "OK", "");
    if (meta)
        free(meta);
    doc_free(&d);
    free(txt);
    return 0;
}

static int cmd_DELETE(int cfd, const char *fname, const char *user)
{
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    // Remove primary artifacts
    unlink(pf);
    unlink(pm);
    unlink(pu);
    // Also remove any checkpoints for this file to reclaim space
    char cpdir[512];
    snprintf(cpdir, sizeof(cpdir), "%s/checkpoints/%s", ROOT, fname);
    DIR *d = opendir(cpdir);
    if (d)
    {
        struct dirent *de;
        char full[768];
        while ((de = readdir(d)))
        {
            if (de->d_name[0] == '.')
                continue;
            snprintf(full, sizeof(full), "%s/%s", cpdir, de->d_name);
            unlink(full);
        }
        closedir(d);
        rmdir(cpdir);
    }
    net_writef(cfd, "OK");
    ss_log(cfd, "DELETE", user, fname, "OK", "");
    replicate_delete(fname);
    return 0;
}

// (deprecated) old global file lock removed in favor of per-sentence locks

static int cmd_MOVE(int cfd, const char *ticket, const char *oldn, const char *newn)
{
    char u[64], fchk[128];
    uint32_t perms = 0;
    if (auth_verify_ticket(ticket, u, sizeof(u), fchk, sizeof(fchk), &perms) != 0 || !(perms & PERM_WRITE) || strcmp(fchk, oldn) != 0)
    {
        net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        return 0;
    }
    char pf1[256], pm1[256], pu1[256];
    mk_paths(oldn, pf1, sizeof(pf1), pm1, sizeof(pm1), pu1, sizeof(pu1));
    char pf2[256], pm2[256], pu2[256];
    mk_paths(newn, pf2, sizeof(pf2), pm2, sizeof(pm2), pu2, sizeof(pu2));
    // Ensure dirs exist for target
    atomic_write_file(pf2, "", 0);
    unlink(pf2);
    rename(pf1, pf2);
    rename(pm1, pm2);
    rename(pu1, pu2);
    net_writef(cfd, "OK");
    ss_log(cfd, "MOVE", u, oldn, "OK", newn);
    replicate_move(oldn, newn);
    return 0;
}

static int cmd_CHECKPOINT(int cfd, const char *ticket, const char *fname, const char *tag)
{
    // Require WRITE permission for checkpoint creation (stronger durability semantics)
    char u[64], fchk[128];
    uint32_t perms = 0;
    if (auth_verify_ticket(ticket, u, sizeof(u), fchk, sizeof(fchk), &perms) != 0 || !(perms & PERM_WRITE) || strcmp(fchk, fname) != 0)
    {
        net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        return 0;
    }
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pf, &txt, &n) < 0)
    {
        txt = strdup("");
        n = 0;
    }
    char cp[512];
    mk_checkpoint_path(fname, tag, cp, sizeof(cp));
    ensure_dir("ss_data/checkpoints");
    atomic_write_file(cp, txt, n);
    free(txt);
    net_writef(cfd, "OK");
    ss_log(cfd, "CHECKPOINT", u, fname, "OK", tag ? tag : "-");
    replicate_checkpoint(fname, tag);
    return 0;
}

static int cmd_VIEWCHECKPOINT(int cfd, const char *ticket, const char *fname, const char *tag)
{
    char u[64], fchk[128];
    uint32_t perms = 0;
    if (auth_verify_ticket(ticket, u, sizeof(u), fchk, sizeof(fchk), &perms) != 0 || !(perms & PERM_READ) || strcmp(fchk, fname) != 0)
    {
        net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        return 0;
    }
    char cp[512];
    mk_checkpoint_path(fname, tag, cp, sizeof(cp));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(cp, &txt, &n) < 0)
    {
        net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
        return 0;
    }
    net_writef(cfd, "OK");
    if (n > 0)
    {
        ssize_t wr = write(cfd, txt, n);
        (void)wr;
    }
    net_writeline(cfd, "");
    net_writeline(cfd, "END");
    free(txt);
    ss_log(cfd, "VIEWCHECKPOINT", u, fname, "OK", tag ? tag : "-");
    return 0;
}

static int cmd_LISTCHECKPOINTS(int cfd, const char *ticket, const char *fname)
{
    char u[64], fchk[128];
    uint32_t perms = 0;
    if (auth_verify_ticket(ticket, u, sizeof(u), fchk, sizeof(fchk), &perms) != 0 || !(perms & PERM_READ) || strcmp(fchk, fname) != 0)
    {
        net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        return 0;
    }
    char dir[512];
    snprintf(dir, sizeof(dir), "%s/checkpoints/%s", ROOT, fname);
    DIR *d = opendir(dir);
    if (!d)
    {
        net_writef(cfd, "OK 0");
        net_writeline(cfd, "END");
        return 0;
    }
    struct dirent *de;
    int cnt = 0;
    while ((de = readdir(d)))
    {
        if (de->d_name[0] == '.')
            continue;
        cnt++;
    }
    rewinddir(d);
    net_writef(cfd, "OK %d", cnt);
    while ((de = readdir(d)))
    {
        if (de->d_name[0] == '.')
            continue;
        char base[256];
        snprintf(base, sizeof(base), "%s", de->d_name);
        size_t L = strlen(base);
        if (L > 4 && strcmp(base + L - 4, ".chk") == 0)
        {
            base[L - 4] = '\0';
        }
        // gather size + mtime
        char full[512];
        snprintf(full, sizeof(full), "%s/checkpoints/%s/%s.chk", ROOT, fname, base);
        struct stat st;
        off_t sz = 0;
        long mt = 0;
        if (stat(full, &st) == 0)
        {
            sz = st.st_size;
            mt = (long)st.st_mtime;
        }
        char line[512];
        snprintf(line, sizeof(line), "%s|%ld|%lld", base, mt, (long long)sz);
        net_writeline(cfd, line);
    }
    closedir(d);
    net_writeline(cfd, "END");
    ss_log(cfd, "LISTCHECKPOINTS", u, fname, "OK", "");
    return 0;
}

static int cmd_REVERT(int cfd, const char *ticket, const char *fname, const char *tag)
{
    // Revert already guarded by WRITE; keep requirement explicit
    char u[64], fchk[128];
    uint32_t perms = 0;
    if (auth_verify_ticket(ticket, u, sizeof(u), fchk, sizeof(fchk), &perms) != 0 || !(perms & PERM_WRITE) || strcmp(fchk, fname) != 0)
    {
        net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        return 0;
    }
    char cp[512];
    mk_checkpoint_path(fname, tag, cp, sizeof(cp));
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(cp, &txt, &n) < 0)
    {
        net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
        return 0;
    }
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    atomic_write_file(pf, txt, n);
    free(txt);
    update_meta_time(fname, "modified");
    net_writef(cfd, "OK");
    ss_log(cfd, "REVERT", u, fname, "OK", tag ? tag : "-");
    replicate_put(fname);
    return 0;
}

static int cmd_WRITE(int cfd, const char *ticket, const char *fname, size_t sentence_idx)
{
    // AUTH validation
    char user[64], file_in[64];
    uint32_t perms = 0;
    if (auth_verify_ticket(ticket, user, sizeof(user), file_in, sizeof(file_in), &perms) != 0 || !(perms & PERM_WRITE) || strcmp(file_in, fname) != 0)
    {
        net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        return 0;
    }
    char pf[256], pm[256], pu[256];
    mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
    long base_version = get_meta_version(fname);
    char *txt = NULL;
    size_t n = 0;
    if (read_entire_file(pf, &txt, &n) < 0)
    {
        txt = strdup("");
        n = 0;
    }
    Doc base;
    if (doc_from_text(txt, &base) < 0)
    {
        free(txt);
        net_writef(cfd, "ERR %d parse", ERR_INTERNAL);
        return 0;
    }
    Doc d;
    if (doc_from_text(txt, &d) < 0)
    {
        free(txt);
        doc_free(&base);
        net_writef(cfd, "ERR %d parse", ERR_INTERNAL);
        return 0;
    }
    // Allow creating the very first empty sentence (0)
    if (d.count == 0 && sentence_idx == 0)
    {
        d.sentences = (Sentence *)realloc(d.sentences, sizeof(Sentence) * 1);
        if (!d.sentences)
        {
            free(txt);
            doc_free(&base);
            doc_free(&d);
            net_writef(cfd, "ERR %d mem", ERR_INTERNAL);
            return 0;
        }
        d.sentences[0].words = NULL;
        d.sentences[0].count = 0;
        d.count = 1;
    }
    else if (sentence_idx == d.count)
    {
        // Append only if the previous sentence is completed (ends with delimiter .!?);
        // otherwise, user must continue the current last sentence.
        int can_append = 0;
        if (d.count > 0)
        {
            Sentence *last = &d.sentences[d.count - 1];
            if (last->count > 0)
            {
                const char *lw = last->words[last->count - 1];
                for (const char *pp = lw; pp && *pp; ++pp)
                {
                    if (*pp == '.' || *pp == '!' || *pp == '?')
                    {
                        can_append = 1;
                        break;
                    }
                }
            }
        }
        if (!can_append)
        {
            free(txt);
            doc_free(&base);
            doc_free(&d);
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            return 0;
        }
        Sentence *newS = (Sentence *)realloc(d.sentences, sizeof(Sentence) * (d.count + 1));
        if (!newS)
        {
            free(txt);
            doc_free(&base);
            doc_free(&d);
            net_writef(cfd, "ERR %d mem", ERR_INTERNAL);
            return 0;
        }
        d.sentences = newS;
        d.sentences[d.count].words = NULL;
        d.sentences[d.count].count = 0;
        d.count++;
    }
    size_t need = (base.count > sentence_idx ? base.count : (sentence_idx + 1));
    FileLocks *fl = get_file_locks(fname, need);
    if (!try_lock_sentence(fl, sentence_idx, user))
    {
        net_writef(cfd, "ERR %d locked", ERR_LOCKED);
        doc_free(&d);
        doc_free(&base);
        free(txt);
        return 0;
    }
    atomic_write_file(pu, txt, n); // undo snapshot
    free(txt);
    net_writef(cfd, "OK BEGIN");
    char line[1024];
    bool split_occurred = false; // legacy flag; no longer used since we don't auto-split on punctuation
    bool abort_session = false;
    bool adjacent_locked = false;
    while (1)
    {
        int r = net_readline(cfd, line, sizeof(line));
        if (r <= 0)
            break;
        if (strcmp(line, "ETIRW\n") == 0 || strcmp(line, "ETIRW") == 0)
            break;
        size_t widx = 0;
        char content[900];
        content[0] = '\0';
        if (sscanf(line, "%zu %899[\x20-\x7E]", &widx, content) >= 1)
        {
            // User-specified semantics:
            //  - Insert-only (no replacement). Insert at index <= current sentence word_count; shift words right.
            //  - Cannot write to a future sentence unless the last existing sentence is finished (delimiter at end).
            //  - Punctuation (. ! ?) does NOT split or stop processing within a single WRITE line; it's just part of text.
            //  - To start a new sentence, begin another WRITE session targeting the next sentence index.
            //  - Multi-word input line is split by spaces and all tokens are applied in order.
            int any_err = 0;
            char bufc[900];
            snprintf(bufc, sizeof(bufc), "%s", content);
            char *p = bufc; // mutable
            // Helper to get next token separated by spaces
            while (*p == ' ')
                p++;
            size_t local_widx = widx;
            while (!any_err && *p)
            {
                // isolate next token
                char *start = p;
                while (*p && *p != ' ')
                    p++;
                char saved = *p;
                *p = '\0';
                const char *tok = start;
                // Skip empty tokens (defensive)
                if (*tok == '\0')
                {
                    *p = saved;
                    while (*p == ' ')
                        p++;
                    continue;
                }

                if (sentence_idx >= d.count)
                {
                    any_err = 1;
                    *p = saved;
                    break;
                }
                Sentence *cur = &d.sentences[sentence_idx];
                int rc_apply = 0;
                if (local_widx <= cur->count)
                    rc_apply = doc_write_insert(&d, sentence_idx, local_widx, tok);
                else
                {
                    rc_apply = -2;
                }
                if (rc_apply != 0)
                {
                    any_err = 1;
                    *p = saved;
                    break;
                }

                // Continue within the same sentence regardless of punctuation in tok
                local_widx += 1;
                *p = saved;
                while (*p == ' ')
                    p++; // advance to next token
            }
            if (abort_session)
                break;
            if (any_err)
            {
                net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
            }
            else
            {
                net_writef(cfd, "OK APPLIED");
            }
        }
        else
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
    }
    char *base_sent = (sentence_idx < base.count) ? sentence_text(&base.sentences[sentence_idx]) : strdup("");
    char *base_next = ((sentence_idx + 1) < base.count) ? sentence_text(&base.sentences[sentence_idx + 1]) : NULL;
    size_t block_start = sentence_idx;
    size_t block_end = d.count;
    if (base_next && *base_next)
    {
        long idxn = find_sentence_by_text(&d, block_start + 1, base_next);
        if (idxn >= 0)
            block_end = (size_t)idxn;
    }
    pthread_mutex_lock(&fl->commit_mu);
    if (abort_session)
    {
        net_writef(cfd, "ERR %d conflict", ERR_CONFLICT);
        pthread_mutex_unlock(&fl->commit_mu);
        free(base_sent);
        if (base_next)
            free(base_next);
        doc_free(&d);
        doc_free(&base);
        unlock_sentence(fl, sentence_idx);
        if (adjacent_locked)
            unlock_sentence(fl, sentence_idx + 1);
        return 0;
    }
    char *cur_txt = NULL;
    size_t cur_n = 0;
    if (read_entire_file(pf, &cur_txt, &cur_n) < 0)
    {
        cur_txt = strdup("");
    }
    Doc cur;
    doc_from_text(cur_txt, &cur);
    long cur_version = get_meta_version(fname);
    if (cur_version != base_version && split_occurred)
    {
        net_writef(cfd, "ERR %d conflict", ERR_CONFLICT);
        pthread_mutex_unlock(&fl->commit_mu);
        free(cur_txt);
        doc_free(&cur);
        free(base_sent);
        if (base_next)
            free(base_next);
        doc_free(&d);
        doc_free(&base);
        unlock_sentence(fl, sentence_idx);
        if (adjacent_locked)
            unlock_sentence(fl, sentence_idx + 1);
        return 0;
    }
    long idx_latest = find_sentence_by_text(&cur, 0, base_sent);
    if (idx_latest < 0)
        idx_latest = (long)((sentence_idx < cur.count) ? sentence_idx : cur.count);
    long idx_next_latest = (base_next && *base_next) ? find_sentence_by_text(&cur, (size_t)(idx_latest + 1), base_next) : (long)cur.count;
    if (idx_next_latest < 0)
        idx_next_latest = (long)cur.count;
    char *left = block_text(&cur, 0, (size_t)idx_latest);
    char *mid = block_text(&d, block_start, block_end);
    char *right = block_text(&cur, (size_t)idx_next_latest, cur.count);
    size_t L = left ? strlen(left) : 0, M = mid ? strlen(mid) : 0, R = right ? strlen(right) : 0;
    size_t need_sz = L + M + R + 3;
    char *merged = (char *)malloc(need_sz);
    if (!merged)
    {
        merged = strdup("");
    }
    merged[0] = '\0';
    if (L)
    {
        strcat(merged, left);
    }
    if (L && M)
        strcat(merged, " ");
    if (M)
    {
        strcat(merged, mid);
    }
    if ((L || M) && R)
        strcat(merged, " ");
    if (R)
    {
        strcat(merged, right);
    }
    size_t merged_len = strlen(merged);
    if (atomic_write_file(pf, merged, merged_len) < 0)
    {
        net_writef(cfd, "ERR %d io", ERR_INTERNAL);
        ss_log(cfd, "WRITE", user, fname, "ERR_INTERNAL", "io");
    }
    else
    {
        net_writef(cfd, "OK COMMIT");
        update_meta_time(fname, "modified");
        increment_meta_version(fname);
        ss_log(cfd, "WRITE", user, fname, "OK", "COMMIT");
        replicate_put(fname);
        notify_nm_changed(user, fname, "PUT");
    }
    pthread_mutex_unlock(&fl->commit_mu);
    free(left);
    free(mid);
    free(right);
    free(merged);
    free(cur_txt);
    doc_free(&cur);
    free(base_sent);
    if (base_next)
        free(base_next);
    doc_free(&d);
    doc_free(&base);
    unlock_sentence(fl, sentence_idx);
    if (adjacent_locked)
        unlock_sentence(fl, sentence_idx + 1);
    return 0;
}

static void *handle_client_thread(void *arg)
{
    int cfd = (int)(intptr_t)arg;
    char line[1024];
    int n = net_readline(cfd, line, sizeof(line));
    if (n <= 0)
    {
        close(cfd);
        return NULL;
    }
    // Commands: CREATE owner filename | READ ticket filename | STREAM ticket filename | WRITE ticket filename sentenceIdx | UNDO ticket filename | INFO ticket filename | DELETE ticket filename | MOVE ticket old new | CHECKPOINT ticket fname tag | VIEWCHECKPOINT ticket fname tag | LISTCHECKPOINTS ticket fname | REVERT ticket fname tag | REPL_* replication commands
    char cmd[16];
    cmd[0] = '\0';
    sscanf(line, "%15s", cmd);
    if (strcmp(cmd, "CREATE") == 0)
    {
        char owner[64], fname[128];
        if (sscanf(line + 6, "%63s %127[\x21-\x7E]", owner, fname) >= 2)
            cmd_CREATE(cfd, owner, fname);
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "READ") == 0)
    {
        char ticket[256], fname[128];
        if (sscanf(line + 4, "%255s %127s", ticket, fname) >= 2)
        {
            char u[64], tf[128];
            uint32_t perms = 0;
            if (auth_verify_ticket(ticket, u, sizeof(u), tf, sizeof(tf), &perms) == 0 && (perms & PERM_READ) && strcmp(tf, fname) == 0)
            {
                send_file_content(cfd, fname, u);
            }
            else
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
            }
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "GETRAW") == 0)
    {
        // Return raw file bytes as stored (with newlines between sentences after commits)
        char ticket[256], fname[128];
        if (sscanf(line + 6, "%255s %127s", ticket, fname) >= 2)
        {
            char u[64];
            if (auth_verify_ticket(ticket, u, sizeof(u), NULL, 0, NULL) == 0)
            {
                char pf[256], pm[256], pu[256];
                mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
                char *txt = NULL;
                size_t n = 0;
                if (read_entire_file(pf, &txt, &n) < 0)
                {
                    net_writef(cfd, "ERR %d not_found", ERR_NOTFOUND);
                }
                else
                {
                    net_writef(cfd, "OK");
                    if (n > 0)
                    {
                        ssize_t wr = write(cfd, txt, n);
                        (void)wr;
                    }
                    net_writeline(cfd, "");
                    net_writeline(cfd, "END");
                    update_meta_time(fname, "last_access");
                    update_meta_kv(fname, "last_access_user", u);
                }
                if (txt)
                    free(txt);
            }
            else
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
            }
        }
        else
        {
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
        }
    }
    else if (strcmp(cmd, "STREAM") == 0)
    {
        char ticket[256], fname[128];
        if (sscanf(line + 6, "%255s %127s", ticket, fname) >= 2)
        {
            char u[64], tf[128];
            uint32_t perms = 0;
            if (auth_verify_ticket(ticket, u, sizeof(u), tf, sizeof(tf), &perms) == 0 && (perms & PERM_READ) && strcmp(tf, fname) == 0)
            {
                cmd_STREAM(cfd, fname, u);
            }
            else
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
            }
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "WRITE") == 0)
    {
        char ticket[256], fname[128];
        size_t sidx = 0;
        if (sscanf(line + 5, "%255s %127s %zu", ticket, fname, &sidx) >= 3)
        {
            cmd_WRITE(cfd, ticket, fname, sidx);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "UNDO") == 0)
    {
        char ticket[256], fname[128];
        if (sscanf(line + 4, "%255s %127s", ticket, fname) >= 2)
        {
            char u[64];
            char tf[128];
            uint32_t perms = 0;
            if (auth_verify_ticket(ticket, u, sizeof(u), tf, sizeof(tf), &perms) == 0)
            {
                if (strcmp(tf, fname) != 0)
                {
                    net_writef(cfd, "ERR %d bad_ticket", ERR_BADREQ);
                    ss_log(cfd, "UNDO", u, fname, "ERR_BADREQ", "file_mismatch");
                }
                else if ((perms & PERM_WRITE) == 0)
                {
                    net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                    ss_log(cfd, "UNDO", u, fname, "ERR_NOAUTH", "no_write_perm");
                }
                else
                {
                    cmd_UNDO(cfd, fname, u);
                }
            }
            else
            {
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
                ss_log(cfd, "UNDO", NULL, fname, "ERR_NOAUTH", "verify_fail");
            }
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "INFO") == 0)
    {
        char ticket[256], fname[128];
        if (sscanf(line + 4, "%255s %127s", ticket, fname) >= 2)
        {
            char u[64];
            if (auth_verify_ticket(ticket, u, sizeof(u), NULL, 0, NULL) == 0)
                cmd_INFO(cfd, fname, u);
            else
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "DELETE") == 0)
    {
        char ticket[256], fname[128];
        if (sscanf(line + 6, "%255s %127s", ticket, fname) >= 2)
        {
            char u[64];
            if (auth_verify_ticket(ticket, u, sizeof(u), NULL, 0, NULL) == 0)
                cmd_DELETE(cfd, fname, u);
            else
                net_writef(cfd, "ERR %d unauthorized", ERR_NOAUTH);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "MOVE") == 0)
    {
        char ticket[256], oldn[128], newn[128];
        if (sscanf(line + 4, "%255s %127s %127s", ticket, oldn, newn) >= 3)
        {
            cmd_MOVE(cfd, ticket, oldn, newn);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "CHECKPOINT") == 0)
    {
        char ticket[256], fname[128], tag[128];
        if (sscanf(line + 10, "%255s %127s %127s", ticket, fname, tag) >= 3)
        {
            cmd_CHECKPOINT(cfd, ticket, fname, tag);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "VIEWCHECKPOINT") == 0)
    {
        char ticket[256], fname[128], tag[128];
        if (sscanf(line + 14, "%255s %127s %127s", ticket, fname, tag) >= 3)
        {
            cmd_VIEWCHECKPOINT(cfd, ticket, fname, tag);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "LISTCHECKPOINTS") == 0)
    {
        char ticket[256], fname[128];
        if (sscanf(line + 15, "%255s %127s", ticket, fname) >= 2)
        {
            cmd_LISTCHECKPOINTS(cfd, ticket, fname);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "REVERT") == 0)
    {
        char ticket[256], fname[128], tag[128];
        if (sscanf(line + 6, "%255s %127s %127s", ticket, fname, tag) >= 3)
        {
            cmd_REVERT(cfd, ticket, fname, tag);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "REPL_PUT") == 0)
    {
        char fname[128];
        if (sscanf(line + 9, " %127s", fname) >= 1)
        {
            char pf[256], pm[256], pu[256];
            mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
            char *buf = NULL;
            size_t cap = 0, len = 0;
            char l2[1024];
            while (1)
            {
                int r2 = net_readline(cfd, l2, sizeof(l2));
                if (r2 <= 0)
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
            if (!buf)
            {
                buf = strdup("");
                len = 0;
            }
            atomic_write_file(pf, buf, len);
            free(buf);
            net_writef(cfd, "OK");
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "REPL_DELETE") == 0)
    {
        char fname[128];
        if (sscanf(line + 12, " %127s", fname) >= 1)
        {
            char pf[256], pm[256], pu[256];
            mk_paths(fname, pf, sizeof(pf), pm, sizeof(pm), pu, sizeof(pu));
            unlink(pf);
            unlink(pm);
            unlink(pu); // remove checkpoints
            char cpdir[512];
            snprintf(cpdir, sizeof(cpdir), "%s/checkpoints/%s", ROOT, fname);
            DIR *d = opendir(cpdir);
            if (d)
            {
                struct dirent *de;
                char full[768];
                while ((de = readdir(d)))
                {
                    if (de->d_name[0] == '.')
                        continue;
                    snprintf(full, sizeof(full), "%s/%s", cpdir, de->d_name);
                    unlink(full);
                }
                closedir(d);
                rmdir(cpdir);
            }
            net_writef(cfd, "OK");
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "REPL_MOVE") == 0)
    {
        char oldn[128], newn[128];
        if (sscanf(line + 10, " %127s %127s", oldn, newn) >= 2)
        {
            char pf1[256], pm1[256], pu1[256], pf2[256], pm2[256], pu2[256];
            mk_paths(oldn, pf1, sizeof(pf1), pm1, sizeof(pm1), pu1, sizeof(pu1));
            mk_paths(newn, pf2, sizeof(pf2), pm2, sizeof(pm2), pu2, sizeof(pu2));
            atomic_write_file(pf2, "", 0);
            unlink(pf2);
            rename(pf1, pf2);
            rename(pm1, pm2);
            rename(pu1, pu2); // move checkpoints dir if exists
            char cp1[512];
            snprintf(cp1, sizeof(cp1), "%s/checkpoints/%s", ROOT, oldn);
            char cp2[512];
            snprintf(cp2, sizeof(cp2), "%s/checkpoints/%s", ROOT, newn);
            struct stat st;
            if (stat(cp1, &st) == 0)
            {
                rename(cp1, cp2);
            }
            net_writef(cfd, "OK");
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "REPL_CREATE") == 0)
    {
        char owner[64], fname[128];
        if (sscanf(line + 12, " %63s %127s", owner, fname) >= 2)
        {
            cmd_CREATE(cfd, owner, fname);
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else if (strcmp(cmd, "REPL_CHECKPOINT") == 0)
    {
        char fname[128], tag[128];
        if (sscanf(line + 15, " %127s %127s", fname, tag) >= 2)
        { // receive checkpoint snapshot content
            char *buf = NULL;
            size_t cap = 0, len = 0;
            char l2[1024];
            while (1)
            {
                int r2 = net_readline(cfd, l2, sizeof(l2));
                if (r2 <= 0)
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
            if (!buf)
            {
                buf = strdup("");
                len = 0;
            }
            ensure_dir("ss_data/checkpoints");
            char cp[512];
            mk_checkpoint_path(fname, tag, cp, sizeof(cp));
            atomic_write_file(cp, buf, len);
            free(buf);
            net_writef(cfd, "OK");
        }
        else
            net_writef(cfd, "ERR %d bad_req", ERR_BADREQ);
    }
    else
    {
        net_writef(cfd, "ERR %d unknown", ERR_BADREQ);
    }
    close(cfd);
    return NULL;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    int port = 9100;
    if (argc > 1)
        port = atoi(argv[1]);
    // Config: legacy SS-driven replication toggle (default off)
    const char *leg = getenv("SS_LEGACY_REPL");
    if (leg && (*leg == '1' || *leg == 'y' || *leg == 'Y'))
        g_legacy_repl = 1;
    else
        g_legacy_repl = 0;
    ensure_dir("ss_data/files");
    ensure_dir("ss_data/meta");
    ensure_dir("ss_data/undo");
    // Optional replica address for active replication
    const char *rep = getenv("REPLICA_ADDR");
    if (rep && *rep)
    {
        snprintf(g_replica_addr, sizeof(g_replica_addr), "%s", rep);
    }
    // Optional: register with NM JSON control if NM_HOST/NM_PORT provided (or default 127.0.0.1:9000)
    const char *nmh = getenv("NM_HOST");
    if (!nmh || !*nmh)
        nmh = "127.0.0.1";
    const char *nmp = getenv("NM_PORT");
    int nm_port = nmp && *nmp ? atoi(nmp) : 9000;
    g_nm_port = nm_port; // for notifications
    int jfd = net_connect(nmh, nm_port + 1);
    if (jfd >= 0)
    {
        // Auto-detect public IP - prefer SS_PUBLIC_IP env var, then network interface, then connection IP
        const char *ss_ip = getenv("SS_PUBLIC_IP");
        char detected_ip[INET_ADDRSTRLEN];
        if (!ss_ip || !*ss_ip)
        {
            struct sockaddr_in local_addr;
            socklen_t addr_len = sizeof(local_addr);
            if (getsockname(jfd, (struct sockaddr *)&local_addr, &addr_len) == 0)
            {
                inet_ntop(AF_INET, &local_addr.sin_addr, detected_ip, sizeof(detected_ip));
                // If localhost, try to get actual network interface IP
                if (strcmp(detected_ip, "127.0.0.1") == 0)
                {
                    FILE *fp = popen("hostname -I 2>/dev/null | awk '{print $1}'", "r");
                    if (fp && fgets(detected_ip, sizeof(detected_ip), fp))
                    {
                        char *nl = strchr(detected_ip, '\n');
                        if (nl)
                            *nl = '\0';
                        if (strlen(detected_ip) > 0 && strcmp(detected_ip, "127.0.0.1") != 0)
                        {
                            ss_ip = detected_ip;
                        }
                    }
                    if (fp)
                        pclose(fp);
                }
                if (!ss_ip)
                    ss_ip = detected_ip;
            }
            else
            {
                ss_ip = "127.0.0.1";
            }
        }
        // Build CSV of files under ss_data/files
        char files_csv[2048];
        files_csv[0] = '\0';
        DIR *d = opendir("ss_data/files");
        if (d)
        {
            struct dirent *de;
            int first = 1;
            while ((de = readdir(d)))
            {
                if (de->d_name[0] == '.')
                    continue;
                const char *nm = de->d_name;
                size_t len = strlen(nm);
                char base[256];
                if (len > 4 && strcmp(nm + len - 4, ".txt") == 0)
                {
                    size_t bl = len - 4;
                    if (bl >= sizeof(base))
                        bl = sizeof(base) - 1;
                    memcpy(base, nm, bl);
                    base[bl] = '\0';
                }
                else
                {
                    snprintf(base, sizeof(base), "%s", nm);
                }
                if (!first && strlen(files_csv) + 1 < sizeof(files_csv))
                    strcat(files_csv, ",");
                first = 0;
                if (strlen(files_csv) + strlen(base) + 1 < sizeof(files_csv))
                    strcat(files_csv, base);
            }
            closedir(d);
        }
        // Also compute self address for NM change notifications
        snprintf(g_self_addr, sizeof(g_self_addr), "%s:%d", ss_ip ? ss_ip : "127.0.0.1", port);
        char j[4096];
        snprintf(j, sizeof(j), "{\"type\":\"SS_REGISTER\",\"ip\":\"%s\",\"ssDataPort\":%d,\"files\":\"%s\"}", ss_ip, port, files_csv);
        if (send_json_frame(jfd, j, strlen(j)) == 0)
        {
            // Try to read ack (best-effort). If it fails, continue.
            char ack[256];
            size_t alen = 0;
            if (recv_json_frame(jfd, ack, sizeof(ack) - 1, &alen) == 0)
            {
                ack[alen] = '\0';
                // Optional: log successful registration
                ss_log(jfd, "SS_REGISTER", NULL, NULL, "OK", "");
            }
            else
            {
                ss_log(jfd, "SS_REGISTER", NULL, NULL, "ERR", "no_ack");
            }
        }
        close(jfd);
    }
    int lfd = net_listen("0.0.0.0", port);
    if (lfd < 0)
    {
        perror("listen");
        return 1;
    }
    printf("[SS] listening on %d\n", port);
    while (1)
    {
        int cfd = net_accept(lfd);
        if (cfd < 0)
            continue;
        pthread_t th;
        pthread_create(&th, NULL, handle_client_thread, (void *)(intptr_t)cfd);
        pthread_detach(th);
    }
    return 0;
}

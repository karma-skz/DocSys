// Fancy CLI rendering utilities: colors + ASCII tables
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include "cli_render.h"

static int g_use_color = 1; // could read from env NO_COLOR

static const char *C_RESET = "\033[0m";
static const char *C_GREEN = "\033[32m";
static const char *C_RED = "\033[31m";
static const char *C_BLUE = "\033[34m";
static const char *C_YELLOW = "\033[33m";
static const char *C_DIM = "\033[2m";
static const char *C_BOLD = "\033[1m";
static const char *C_MAGENTA = "\033[35m";
static const char *C_CYAN = "\033[36m";

void cr_init(void)
{
    const char *nc = getenv("NO_COLOR");
    if (nc && *nc)
        g_use_color = 0;
}

static void out(const char *s) { fputs(s, stdout); }
static void outc(const char *color, const char *msg)
{
    if (g_use_color)
        out(color);
    out(msg);
    if (g_use_color)
        out(C_RESET);
}
static void rtrim(char *s)
{
    if (!s)
        return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
    {
        s[--n] = '\0';
    }
}

void cr_success(const char *msg)
{
    outc(C_GREEN, msg);
    out("\n");
}
void cr_error(const char *msg)
{
    outc(C_RED, msg);
    out("\n");
}
void cr_info(const char *msg)
{
    outc(C_BLUE, msg);
    out("\n");
}

// Draw horizontal line for table width
static void draw_hline(size_t widths[], size_t cols)
{
    out("+");
    for (size_t c = 0; c < cols; c++)
    {
        for (size_t i = 0; i < widths[c] + 2; i++)
            out("-");
        out("+");
    }
    out("\n");
}

void cr_render_table(const char *title, const char **headers, size_t cols, const char ***rows, size_t rows_count)
{
    size_t *widths = (size_t *)calloc(cols, sizeof(size_t));
    if (!widths)
        return;
    for (size_t c = 0; c < cols; c++)
    {
        widths[c] = strlen(headers[c]);
    }
    for (size_t r = 0; r < rows_count; r++)
    {
        for (size_t c = 0; c < cols; c++)
        {
            size_t L = rows[r][c] ? strlen(rows[r][c]) : 0;
            if (L > widths[c])
                widths[c] = L;
        }
    }
    if (title)
    {
        outc(C_YELLOW, title);
        out("\n");
    }
    draw_hline(widths, cols);
    out("|");
    for (size_t c = 0; c < cols; c++)
    {
        out(" ");
        outc(C_BLUE, headers[c]);
        for (size_t i = strlen(headers[c]); i < widths[c]; i++)
            out(" ");
        out(" |");
    }
    out("\n");
    draw_hline(widths, cols);
    for (size_t r = 0; r < rows_count; r++)
    {
        out("|");
        for (size_t c = 0; c < cols; c++)
        {
            out(" ");
            const char *cell = rows[r][c] ? rows[r][c] : "";
            out(cell);
            for (size_t i = strlen(cell); i < widths[c]; i++)
                out(" ");
            out(" |");
        }
        out("\n");
    }
    draw_hline(widths, cols);
    free(widths);
}

void cr_render_list(const char *title, const char **items, size_t count)
{
    if (title)
    {
        outc(C_YELLOW, title);
        out("\n");
    }
    for (size_t i = 0; i < count; i++)
    {
        outc(C_DIM, "-> ");
        out(items[i]);
        out("\n");
    }
}

void cr_render_view_simple(const char **names, size_t n) { cr_render_list("Files", names, n); }

// Input lines: name | words | chars | last_access | owner
void cr_render_view_long(const char **lines, size_t n)
{
    const char *headers[] = {"Filename", "Words", "Chars", "Last Access", "Owner"};
    size_t cols = 5;
    const char ***rows = (const char ***)calloc(n, sizeof(char **));
    if (!rows)
        return;
    for (size_t i = 0; i < n; i++)
    {
        char *dup = strdup(lines[i]);
        if (!dup)
        {
            rows[i] = NULL;
            continue;
        }
        // split by '|'
        char **cells = (char **)calloc(cols, sizeof(char *));
        size_t ci = 0;
        char *p = dup;
        while (ci < cols)
        {
            char *bar = strchr(p, '|');
            if (bar)
            {
                *bar = '\0';
                rtrim(p);
                cells[ci++] = strdup(p);
                p = bar + 1;
                while (*p == ' ')
                    p++;
            }
            else
            {
                rtrim(p);
                cells[ci++] = strdup(p);
                break;
            }
        }
        // pad remaining
        while (ci < cols)
        {
            cells[ci++] = strdup("");
        }
        rows[i] = (const char **)cells;
        free(dup);
    }
    cr_render_table("Files (detailed)", headers, cols, rows, n);
    for (size_t i = 0; i < n; i++)
    {
        if (rows[i])
        {
            for (size_t c = 0; c < cols; c++)
            {
                free((void *)rows[i][c]);
            }
            free((void *)rows[i]);
        }
    }
    free(rows);
}

static void kv_out(const char *k, const char *v)
{
    outc(C_DIM, "• ");
    outc(C_BLUE, k);
    out(": ");
    outc(C_GREEN, v);
    out("\n");
}

void cr_render_info_kv(const char *ok_line)
{
    // Expect: OK file=... owner=... <words>_words <chars>_chars created= modified= access= access_user= ACL=[...]
    if (strncmp(ok_line, "OK", 2) != 0)
    {
        cr_error(ok_line);
        return;
    }
    char buf[2048];
    snprintf(buf, sizeof(buf), "%s", ok_line);
    char *tokens[64];
    size_t tcount = 0;
    char *p = buf;
    while (*p)
    {
        while (isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        char *start = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        if (*p)
        {
            *p = '\0';
            p++;
        }
        tokens[tcount++] = start;
        if (tcount >= 64)
            break;
    }
    const char *file = "-", *owner = "-", *words = "-", *chars = "-", *created = "-", *modified = "-", *access = "-", *access_user = "-", *acl = "-";
    for (size_t i = 0; i < tcount; i++)
    {
        if (strncmp(tokens[i], "file=", 5) == 0)
            file = tokens[i] + 5;
        else if (strncmp(tokens[i], "owner=", 6) == 0)
            owner = tokens[i] + 6;
        else if (strstr(tokens[i], "_words"))
        {
            words = tokens[i];
        }
        else if (strstr(tokens[i], "_chars"))
        {
            chars = tokens[i];
        }
        else if (strncmp(tokens[i], "created=", 8) == 0)
            created = tokens[i] + 8;
        else if (strncmp(tokens[i], "modified=", 9) == 0)
            modified = tokens[i] + 9;
        else if (strncmp(tokens[i], "access=", 7) == 0)
            access = tokens[i] + 7;
        else if (strncmp(tokens[i], "access_user=", 12) == 0)
            access_user = tokens[i] + 12;
        else if (strncmp(tokens[i], "ACL=", 4) == 0)
            acl = tokens[i] + 4;
    }
    cr_info("File Information");
    kv_out("File", file);
    kv_out("Owner", owner);
    kv_out("Words", words);
    kv_out("Chars", chars);
    kv_out("Created", created);
    kv_out("Modified", modified);
    kv_out("Last Access Epoch", access);
    kv_out("Last Access User", access_user);
    kv_out("ACL", acl);
}

void cr_render_checkpoints(const char **tags, size_t n) { cr_render_list("Checkpoints", tags, n); }

void cr_render_info_table(const char *ok_line)
{
    if (!ok_line || strncmp(ok_line, "OK", 2) != 0)
    {
        cr_error(ok_line ? ok_line : "ERR");
        return;
    }
    // Tokenize by spaces preserving key=value and tokens like "123_words"
    char buf[2048];
    snprintf(buf, sizeof(buf), "%s", ok_line);
    char *tokens[64];
    size_t tcount = 0;
    char *p = buf;
    while (*p)
    {
        while (isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        char *start = p;
        while (*p && !isspace((unsigned char)*p))
            p++;
        if (*p)
        {
            *p = '\0';
            p++;
        }
        tokens[tcount++] = start;
        if (tcount >= 64)
            break;
    }
    const char *file = "-", *owner = "-", *sentences = NULL, *words = "-", *chars = "-", *created = "-", *modified = "-", *access = "-", *access_user = "-", *acl = "-";
    for (size_t i = 0; i < tcount; i++)
    {
        if (strncmp(tokens[i], "file=", 5) == 0)
            file = tokens[i] + 5;
        else if (strncmp(tokens[i], "owner=", 6) == 0)
            owner = tokens[i] + 6;
        else if (strstr(tokens[i], "_sentences"))
            sentences = tokens[i];
        else if (strstr(tokens[i], "_words"))
            words = tokens[i];
        else if (strstr(tokens[i], "_chars"))
            chars = tokens[i];
        else if (strncmp(tokens[i], "created=", 8) == 0)
            created = tokens[i] + 8;
        else if (strncmp(tokens[i], "modified=", 9) == 0)
            modified = tokens[i] + 9;
        else if (strncmp(tokens[i], "access=", 7) == 0)
            access = tokens[i] + 7;
        else if (strncmp(tokens[i], "access_user=", 12) == 0)
            access_user = tokens[i] + 12;
        else if (strncmp(tokens[i], "ACL=", 4) == 0)
            acl = tokens[i] + 4;
    }
    // Build rows (Key, Value)
    const char *headers[] = {"Key", "Value"};
    const char ***rows = NULL;
    size_t rcnt = 0, cap = 0;
#define ADD_ROW(K, V)                                                                    \
    do                                                                                   \
    {                                                                                    \
        if ((V) && *(V))                                                                 \
        {                                                                                \
            if (rcnt == cap)                                                             \
            {                                                                            \
                size_t nc = cap ? cap * 2 : 8;                                           \
                const char ***tmp = (const char ***)realloc(rows, nc * sizeof(char **)); \
                if (!tmp)                                                                \
                    break;                                                               \
                rows = tmp;                                                              \
                cap = nc;                                                                \
            }                                                                            \
            char **cells = (char **)calloc(2, sizeof(char *));                           \
            cells[0] = strdup((K));                                                      \
            cells[1] = strdup((V));                                                      \
            rows[rcnt++] = (const char **)cells;                                         \
        }                                                                                \
    } while (0)
    cr_info("File Information");
    ADD_ROW("File", file);
    ADD_ROW("Owner", owner);
    if (sentences)
        ADD_ROW("Sentences", sentences);
    ADD_ROW("Words", words);
    ADD_ROW("Chars", chars);
    ADD_ROW("Created", created);
    ADD_ROW("Modified", modified);
    ADD_ROW("Last Access", access);
    ADD_ROW("Last Access User", access_user);
    ADD_ROW("ACL", acl);
    cr_render_table(NULL, headers, 2, rows, rcnt);
    for (size_t i = 0; i < rcnt; i++)
    {
        for (int c = 0; c < 2; c++)
        {
            free((void *)rows[i][c]);
        }
        free((void *)rows[i]);
    }
    free(rows);
#undef ADD_ROW
}

// Pretty status line renderer: adds icons, colors, subtle formatting
void cr_render_status(const char *line)
{
    if (!line)
    {
        return;
    }
    if (strncmp(line, "OK", 2) == 0)
    {
        // Extract remainder after OK
        const char *rest = line + 2;
        while (*rest == ' ' || *rest == '\t')
            rest++;
        if (g_use_color)
        {
            printf("%s%s✔%s %s%s%s\n", C_GREEN, C_BOLD, C_RESET, C_GREEN, rest && *rest ? rest : "success", C_RESET);
        }
        else
        {
            printf("OK %s\n", rest && *rest ? rest : "success");
        }
    }
    else if (strncmp(line, "ERR", 3) == 0)
    {
        // Show error code and description
        const char *rest = line + 3;
        while (*rest == ' ' || *rest == '\t')
            rest++;
        if (g_use_color)
        {
            printf("%s%s✖%s %s%s%s\n", C_RED, C_BOLD, C_RESET, C_RED, rest && *rest ? rest : "error", C_RESET);
        }
        else
        {
            printf("ERR %s\n", rest && *rest ? rest : "error");
        }
    }
    else
    {
        // Neutral info line
        if (g_use_color)
        {
            printf("%s%s∙%s %s%s\n", C_CYAN, C_BOLD, C_RESET, C_RESET, line);
        }
        else
        {
            printf("%s\n", line);
        }
    }
}

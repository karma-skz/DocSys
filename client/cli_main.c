// Enhanced CLI: talks to NM/SS and renders colorful structured output
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "net.h"
#include <unistd.h>
#include <stdarg.h>
#include <errno.h>
#include "errors.h"
#include "net_proto.h"
#include "cli_render.h"
#include "fsutil.h"
#include "auth.h"
#include <termios.h>
#include <ctype.h>

// Case-insensitive string comparison helper
static inline int streq(const char *a, const char *b)
{
    return strcasecmp(a, b) == 0;
}

static const char *NM_HOST = "127.0.0.1";
static int NM_PORT = 9000;
static int PRETTY = 1; // default to pretty human-friendly output
// Optional: force SS address (host:port) overriding NM LOOKUP result
static const char *SS_ADDR_OVERRIDE = NULL;

static void usage(const char *argv0)
{
    fprintf(stderr, "Usage: %s --user <u> CMD ...\n", argv0);
    fprintf(stderr, "Commands:\n");
    fprintf(stderr, "  AUTH: SIGNUP | LOGIN | VIEWUSERS (admin only)\n");
    fprintf(stderr, "  BROWSE: VIEW | LIST | CLIENTS | SS | HEALTH | ERRORS | SEARCH <prefix>\n");
    fprintf(stderr, "  DOCS: CREATE <file> | ADDACCESS -R|-W <file> <user> | REMACCESS <file> <user> | READ <file> | STREAM <file> | WRITE <file> <sent> (then lines: <idx> <content> ... ETIRW) | UNDO <file> | INFO <file> | CREATEFOLDER <path> | VIEWFOLDER <path> [-a] [-l] | MOVE <file> <folder>\n");
    fprintf(stderr, "Notes: Most DOCS commands require you to LOGIN first; SIGNUP creates a new user with a password (stored server-side as a salted hash).\n");
}

// forward
static int nm_cmd(char *resp, size_t cap, const char *fmt, ...);

static int read_password_hidden(const char *prompt, char *out, size_t out_sz)
{
    if (!out || out_sz == 0)
        return -1;
    fprintf(stdout, "%s", prompt);
    fflush(stdout);
    int hide = isatty(STDIN_FILENO);
    struct termios oldt, newt;
    if (hide)
    {
        if (tcgetattr(STDIN_FILENO, &oldt) == 0)
        {
            newt = oldt;
            newt.c_lflag &= ~ECHO;
            (void)tcsetattr(STDIN_FILENO, TCSANOW, &newt);
        }
        else
        {
            hide = 0;
        }
    }
    if (!fgets(out, (int)out_sz, stdin))
    {
        if (hide)
            (void)tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        return -1;
    }
    if (hide)
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    size_t L = strlen(out);
    while (L > 0 && (out[L - 1] == '\n' || out[L - 1] == '\r'))
        out[--L] = '\0';
    fprintf(stdout, "\n");
    return 0;
}

static int ensure_logged_in(const char *user)
{
    // Allow bypass for read-only browse commands; this is called conditionally.
    ensure_dir("run/cli_sessions");
    char path[256];
    snprintf(path, sizeof(path), "run/cli_sessions/%s.session", user);
    FILE *f = fopen(path, "r");
    if (f)
    {
        fclose(f);
        return 0;
    }
    // Prompt up to 3 tries
    for (int tries = 0; tries < 3; tries++)
    {
        char pw[128];
        if (read_password_hidden("Password: ", pw, sizeof(pw)) != 0)
            return -1;
        char resp[256];
        if (nm_cmd(resp, sizeof(resp), "LOGIN %s %s", user, pw) > 0 && strncmp(resp, "OK", 2) == 0)
        {
            FILE *wf = fopen(path, "w");
            if (wf)
            {
                fputs("OK\n", wf);
                fclose(wf);
            }
            return 0;
        }
        else
        {
            fprintf(stderr, "Login failed. Try again.\n");
        }
    }
    return -1;
}

static int nm_cmd(char *resp, size_t cap, const char *fmt, ...)
{
    int fd = net_connect(NM_HOST, NM_PORT);
    if (fd < 0)
    {
        perror("connect NM");
        return -1;
    }
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    net_writeline(fd, buf);
    int n = net_readline(fd, resp, cap);
    return (close(fd), n);
}

static int ss_connect(const char *addr)
{
    char host[128];
    int port = 0;
    if (sscanf(addr, "%127[^:]:%d", host, &port) != 2)
        return -1;
    return net_connect(host, port);
}

// Forward declaration for command execution
static int execute_command(const char *user, int argc, char **argv);

int main(int argc, char **argv)
{
    const char *envh = getenv("NM_HOST");
    if (envh && *envh)
        NM_HOST = envh;
    const char *envp = getenv("NM_PORT");
    if (envp && *envp)
        NM_PORT = atoi(envp);
    const char *envss = getenv("SS_ADDR");
    if (envss && *envss)
        SS_ADDR_OVERRIDE = envss;
    const char *envpretty = getenv("CLI_PRETTY");
    if (envpretty && *envpretty)
        PRETTY = atoi(envpretty) != 0;
    cr_init();
    if (argc < 2)
    {
        usage(argv[0]);
        return 1;
    }
    const char *user = NULL;
    int ai = 1;
    // allow optional --pretty flag anywhere before command
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "--pretty") == 0)
        {
            PRETTY = 1;
            for (int j = i; j + 1 < argc; j++)
            {
                argv[j] = argv[j + 1];
            }
            argc--;
            i--;
        }
    }
    if (argc >= 3 && strcmp(argv[1], "--user") == 0)
    {
        user = argv[2];
        ai = 3;
    }
    if (!user)
    {
        fprintf(stderr, "--user required\n");
        return 1;
    }
    // HELLO and JSON REGISTER_CLIENT (best-effort)
    char resp[1024];
    nm_cmd(resp, sizeof(resp), "HELLO %s", user);
    int jfd = net_connect(NM_HOST, NM_PORT + 1);
    if (jfd >= 0)
    {
        char jb[256];
        snprintf(jb, sizeof(jb), "{\"type\":\"REGISTER_CLIENT\",\"username\":\"%s\",\"ip\":\"127.0.0.1\",\"client_port\":0}", user);
        send_json_frame(jfd, jb, strlen(jb));
        close(jfd);
    }

    // If no command provided, enter interactive mode
    if (ai >= argc)
    {
        // Interactive shell mode
        char *line = NULL;
        size_t line_cap = 0;
        ssize_t line_len;

        printf("DocSys CLI - Interactive Mode\n");
        printf("Type 'exit' or 'quit' to leave, 'help' for command list\n\n");

        while (1)
        {
            printf("%s> ", user);
            fflush(stdout);

            line_len = getline(&line, &line_cap, stdin);
            if (line_len <= 0)
            {
                // EOF or error
                break;
            }

            // Strip trailing newline
            if (line_len > 0 && line[line_len - 1] == '\n')
            {
                line[line_len - 1] = '\0';
                line_len--;
            }

            // Skip empty lines
            if (line_len == 0 || line[0] == '\0')
            {
                continue;
            }

            // Check for exit commands
            if (streq(line, "exit") || streq(line, "quit"))
            {
                break;
            }

            // Show help
            if (streq(line, "help"))
            {
                usage(argv[0]);
                continue;
            }

            // Tokenize the line into argc/argv
            char *cmd_argv[128];
            int cmd_argc = 0;
            char *token = strtok(line, " \t");
            while (token != NULL && cmd_argc < 127)
            {
                cmd_argv[cmd_argc++] = token;
                token = strtok(NULL, " \t");
            }
            cmd_argv[cmd_argc] = NULL;

            if (cmd_argc == 0)
            {
                continue;
            }

            // Execute the command
            execute_command(user, cmd_argc, cmd_argv);
        }

        if (line)
            free(line);
        return 0;
    }

    // Single command mode - execute and exit
    return execute_command(user, argc - ai, &argv[ai]);
}

static int execute_command(const char *user, int argc, char **argv)
{
    if (argc < 1)
        return 1;

    // Helper: pretty status output wrapper
    auto void pretty_status_out(const char *raw)
    {
        if (!raw)
            return;
        if (PRETTY)
        {
            cr_render_status(raw);
        }
        else
        {
            fputs(raw, stdout);
        }
    }

    char resp[1024];
    int ai = 0;
    const char *cmd = argv[ai++];
    // AUTH commands first (no login required)
    if (streq(cmd, "SIGNUP"))
    {
        char pw1[128], pw2[128];
        if (read_password_hidden("Set password: ", pw1, sizeof(pw1)) != 0)
            return 1;
        if (read_password_hidden("Confirm password: ", pw2, sizeof(pw2)) != 0)
            return 1;
        if (strcmp(pw1, pw2) != 0)
        {
            fprintf(stderr, "Passwords do not match.\n");
            return 1;
        }
        char resp[256];
        if (nm_cmd(resp, sizeof(resp), "SIGNUP %s %s", user, pw1) <= 0)
            return 1;
        pretty_status_out(resp);
        return 0;
    }
    else if (streq(cmd, "LOGIN"))
    {
        if (ensure_logged_in(user) == 0)
        {
            pretty_status_out("OK logged_in");
            return 0;
        }
        return 1;
    }
    else if (streq(cmd, "VIEWUSERS"))
    {
        // Admin-only listing of users db with active split
        // Require login first (ensure_logged_in will enforce password) then check local user is 'admin'
        if (strcmp(user, "admin") != 0)
        {
            fprintf(stderr, "ERR %d unauthorized\n", ERR_NOAUTH);
            return 1;
        }
        if (ensure_logged_in(user) != 0)
            return 1;
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[128];
        snprintf(buf, sizeof(buf), "VIEWUSERS %s", user);
        net_writeline(fd, buf);
        const char *lines[1024];
        size_t ln = 0;
        char resp[512];
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (ln < 1024)
                lines[ln++] = strdup(resp);
        }
        close(fd);
        // Parse lines skipping header OK
        typedef struct
        {
            char user[64];
            char salt[32];
            char hash[32];
            int active;
        } Row;
        Row rows[1024];
        size_t rc = 0;
        for (size_t i = 0; i < ln; i++)
        {
            const char *L = lines[i];
            if (!L || !*L)
                continue;
            if (strncmp(L, "OK", 2) == 0)
                continue;
            const char *userPos = strstr(L, "USER ");
            if (!userPos)
                continue;
            char u[64] = "", s[64] = "", h[64] = "";
            int act = -1;
            // Robust parse: extract tokens via strstr rather than strict sscanf only
            // Format: USER <user> salt=<salt> hash=<hash> active=<n>
            // Use sscanf fallback if pattern matches.
            if (sscanf(userPos, "USER %63[^ ] salt=%63[^ ] hash=%63[^ ] active=%d", u, s, h, &act) == 4)
            {
                if (rc < 1024)
                {
                    snprintf(rows[rc].user, sizeof(rows[rc].user), "%s", u);
                    snprintf(rows[rc].salt, sizeof(rows[rc].salt), "%s", s);
                    snprintf(rows[rc].hash, sizeof(rows[rc].hash), "%s", h);
                    rows[rc].active = act > 0 ? 1 : 0;
                    rc++;
                }
            }
        }
        // Build two tables
        const char *headers[] = {"User", "Active", "Salt", "Hash"};
        // Count active/inactive
        size_t actC = 0, inactC = 0;
        for (size_t i = 0; i < rc; i++)
        {
            if (rows[i].active)
                actC++;
            else
                inactC++;
        }
        if (rc == 0 && ln > 0)
        {
            fprintf(stderr, "[WARN] VIEWUSERS: parsed 0 user rows; raw lines=%zu\n", ln);
        }
        // Active table
        if (PRETTY)
        {
            // Active
            const char ***actRows = (const char ***)calloc(actC, sizeof(char **));
            size_t ai = 0;
            for (size_t i = 0; i < rc; i++)
            {
                if (!rows[i].active)
                    continue;
                char **cells = (char **)calloc(4, sizeof(char *));
                cells[0] = strdup(rows[i].user);
                cells[1] = strdup("yes");
                cells[2] = strdup(rows[i].salt);
                cells[3] = strdup(rows[i].hash);
                actRows[ai++] = (const char **)cells;
            }
            cr_render_table("Active Users", headers, 4, actRows, actC);
            for (size_t i = 0; i < actC; i++)
            {
                char **cells = (char **)actRows[i];
                for (int c = 0; c < 4; c++)
                    free(cells[c]);
                free(cells);
            }
            free(actRows);
            // Inactive
            const char ***inactRows = (const char ***)calloc(inactC, sizeof(char **));
            size_t ii = 0;
            for (size_t i = 0; i < rc; i++)
            {
                if (rows[i].active)
                    continue;
                char **cells = (char **)calloc(4, sizeof(char *));
                cells[0] = strdup(rows[i].user);
                cells[1] = strdup("no");
                cells[2] = strdup(rows[i].salt);
                cells[3] = strdup(rows[i].hash);
                inactRows[ii++] = (const char **)cells;
            }
            cr_render_table("Inactive Users", headers, 4, inactRows, inactC);
            for (size_t i = 0; i < inactC; i++)
            {
                char **cells = (char **)inactRows[i];
                for (int c = 0; c < 4; c++)
                    free(cells[c]);
                free(cells);
            }
            free(inactRows);
        }
        else
        {
            printf("Active Users (count=%zu)\n", actC);
            for (size_t i = 0; i < rc; i++)
            {
                if (rows[i].active)
                    printf("%s yes %s %s\n", rows[i].user, rows[i].salt, rows[i].hash);
            }
            printf("\nInactive Users (count=%zu)\n", inactC);
            for (size_t i = 0; i < rc; i++)
            {
                if (!rows[i].active)
                    printf("%s no %s %s\n", rows[i].user, rows[i].salt, rows[i].hash);
            }
        }
        for (size_t i = 0; i < ln; i++)
            free((void *)lines[i]);
        return 0;
    }

    // New NM commands: CREATE, CREATEFOLDER, VIEWFOLDER, MOVE, REQACCESS, VIEWREQUESTS, APPROVE, DENY
    // Gate most commands on login
    if (!(streq(cmd, "VIEW") || streq(cmd, "LIST") || streq(cmd, "CLIENTS") || streq(cmd, "SS") || streq(cmd, "HEALTH") || streq(cmd, "ERRORS") || streq(cmd, "SEARCH")))
    {
        if (ensure_logged_in(user) != 0)
        {
            fprintf(stderr, "ERR %d unauthorized\n", ERR_NOAUTH);
            return 1;
        }
    }
    if (streq(cmd, "CREATE"))
    {
        // CREATE <file>
        const char *fname = argv[ai++];
        if (!fname)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "CREATE %s %s", fname, user);
        if (rc <= 0)
            return 1;
        pretty_status_out(resp);
        return 0;
    }
    else if (streq(cmd, "CREATEFOLDER"))
    {
        const char *folder = argv[ai++];
        if (!folder)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "CREATEFOLDER %s %s", folder, user);
        if (rc <= 0)
            return 1;
        pretty_status_out(resp);
        return 0;
    }
    else if (streq(cmd, "VIEWFOLDER"))
    {
        // VIEWFOLDER <folder> [-a] [-l]
        const char *folder = argv[ai++];
        if (!folder)
        {
            usage(argv[0]);
            return 1;
        }
        const char *flag1 = (ai < argc && argv[ai][0] == '-') ? argv[ai++] : NULL;
        const char *flag2 = (ai < argc && argv[ai][0] == '-') ? argv[ai++] : NULL;
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        if (flag1 && flag2)
            snprintf(buf, sizeof(buf), "VIEWFOLDER %s %s %s", folder, flag1, user);
        else if (flag1)
            snprintf(buf, sizeof(buf), "VIEWFOLDER %s %s %s", folder, flag1, user);
        else
            snprintf(buf, sizeof(buf), "VIEWFOLDER %s %s", folder, user);
        net_writeline(fd, buf);
        // Collect lines and render
        const char *lines[2048];
        size_t ln = 0;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (ln < 2048)
            {
                lines[ln++] = strdup(resp);
            }
        }
        int long_mode = 0;
        for (size_t i = 0; i < ln; i++)
        {
            if (strstr(lines[i], "FILENAME |"))
            {
                long_mode = 1;
                break;
            }
        }
        if (long_mode)
        {
            // Align VIEWFOLDER -l with INFO: build rows using per-file INFO values
            size_t start = 0;
            for (size_t i = 0; i < ln; i++)
            {
                if (strstr(lines[i], "FILENAME |"))
                {
                    start = i + 1;
                    break;
                }
            }
            size_t count = ln > start ? (ln - start) : 0;
            char **names = (char **)calloc(count, sizeof(char *));
            size_t ncount = 0;
            for (size_t i = start; i < ln; i++)
            {
                const char *line = lines[i];
                const char *bar = strchr(line, '|');
                size_t L = bar ? (size_t)(bar - line) : strlen(line);
                while (L > 0 && (line[L - 1] == ' ' || line[L - 1] == '\t' || line[L - 1] == '\r' || line[L - 1] == '\n'))
                    L--;
                size_t s = 0;
                while (s < L && (line[s] == ' ' || line[s] == '\t'))
                    s++;
                size_t len = (L > s) ? (L - s) : 0;
                char *name = (char *)calloc(len + 1, 1);
                if (name && len)
                    memcpy(name, line + s, len);
                if (name)
                    names[ncount++] = name;
            }
            const char *headers[] = {"Filename", "Words", "Chars", "Last Access", "Owner"};
            const char ***rows = (const char ***)calloc(ncount, sizeof(char **));
            for (size_t i = 0; i < ncount; i++)
            {
                char info_resp[1024];
                if (nm_cmd(info_resp, sizeof(info_resp), "INFO %s %s", names[i], user) <= 0 || strncmp(info_resp, "OK", 2) != 0)
                {
                    char **cells = (char **)calloc(5, sizeof(char *));
                    cells[0] = names[i];
                    cells[1] = strdup("-");
                    cells[2] = strdup("-");
                    cells[3] = strdup("-");
                    cells[4] = strdup("-");
                    rows[i] = (const char **)cells;
                    continue;
                }
                char buf2[1024];
                snprintf(buf2, sizeof(buf2), "%s", info_resp);
                char *tokens[64];
                size_t tcount = 0;
                char *p2 = buf2;
                while (*p2)
                {
                    while (*p2 == ' ' || *p2 == '\t' || *p2 == '\r' || *p2 == '\n')
                        p2++;
                    if (!*p2)
                        break;
                    char *startp = p2;
                    while (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != '\r' && *p2 != '\n')
                        p2++;
                    if (*p2)
                    {
                        *p2 = '\0';
                        p2++;
                    }
                    tokens[tcount++] = startp;
                    if (tcount >= 64)
                        break;
                }
                const char *owner = "-";
                const char *access = "-";
                const char *words_tok = NULL;
                const char *chars_tok = NULL;
                for (size_t t = 0; t < tcount; t++)
                {
                    if (strncmp(tokens[t], "owner=", 6) == 0)
                        owner = tokens[t] + 6;
                    else if (strncmp(tokens[t], "access=", 7) == 0)
                        access = tokens[t] + 7;
                    else if (strstr(tokens[t], "_words"))
                        words_tok = tokens[t];
                    else if (strstr(tokens[t], "_chars"))
                        chars_tok = tokens[t];
                }
                char *words_val = NULL;
                char *chars_val = NULL;
                if (words_tok)
                {
                    const char *us = strchr(words_tok, '_');
                    size_t nlen = us ? (size_t)(us - words_tok) : strlen(words_tok);
                    words_val = (char *)calloc(nlen + 1, 1);
                    if (words_val && nlen)
                        memcpy(words_val, words_tok, nlen);
                }
                if (chars_tok)
                {
                    const char *us = strchr(chars_tok, '_');
                    size_t nlen = us ? (size_t)(us - chars_tok) : strlen(chars_tok);
                    chars_val = (char *)calloc(nlen + 1, 1);
                    if (chars_val && nlen)
                        memcpy(chars_val, chars_tok, nlen);
                }
                char **cells = (char **)calloc(5, sizeof(char *));
                cells[0] = names[i];
                cells[1] = words_val ? words_val : strdup("-");
                cells[2] = chars_val ? chars_val : strdup("-");
                cells[3] = strdup(access ? access : "-");
                cells[4] = strdup(owner ? owner : "-");
                rows[i] = (const char **)cells;
            }
            cr_render_table("Files (detailed)", headers, 5, rows, ncount);
            for (size_t i = 0; i < ncount; i++)
            {
                if (rows[i])
                {
                    for (int c = 1; c < 5; c++)
                        free((void *)rows[i][c]);
                    free((void *)rows[i][0]);
                    free((void *)rows[i]);
                }
            }
            free(rows);
            free(names);
        }
        else
        {
            size_t start = (ln && strncmp(lines[0], "OK", 2) == 0) ? 1 : 0;
            cr_render_view_simple(&lines[start], ln > start ? ln - start : 0);
        }
        for (size_t i = 0; i < ln; i++)
        {
            free((void *)lines[i]);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "MOVE"))
    {
        const char *fname = argv[ai++];
        const char *folder = argv[ai++];
        if (!fname || !folder)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "MOVE %s %s %s", fname, folder, user);
        if (rc <= 0)
            return 1;
        printf("%s", resp);
        return 0;
    }
    else if (streq(cmd, "ADDACCESS"))
    {
        const char *flag = argv[ai++];
        const char *fname = argv[ai++];
        const char *who = argv[ai++];
        if (!flag || !fname || !who)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "ADDACCESS %s %s %s %s", flag, fname, who, user);
        if (rc <= 0)
            return 1;
        printf("%s", resp);
        return 0;
    }
    else if (streq(cmd, "REMACCESS"))
    {
        const char *fname = argv[ai++];
        const char *who = argv[ai++];
        if (!fname || !who)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "REMACCESS %s %s %s", fname, who, user);
        if (rc <= 0)
            return 1;
        printf("%s", resp);
        return 0;
    }
    else if (streq(cmd, "REQACCESS"))
    {
        const char *fname = argv[ai++];
        const char *flag = argv[ai++];
        if (!fname || !flag)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "REQACCESS %s %s %s", fname, flag, user);
        if (rc <= 0)
            return 1;
        printf("%s", resp);
        return 0;
    }
    else if (streq(cmd, "VIEWREQUESTS"))
    {
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        snprintf(buf, sizeof(buf), "VIEWREQUESTS %s", user);
        net_writeline(fd, buf);
        const char *rows[1024];
        size_t rcnt = 0;
        int ok_seen = 0;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (strncmp(resp, "OK", 2) == 0)
            {
                ok_seen = 1;
                continue;
            }
            if (rcnt < 1024)
                rows[rcnt++] = strdup(resp);
        }
        if (PRETTY)
        {
            // Build table: File | User | Perm
            const char *headers[] = {"File", "User", "Perm"};
            const char ***trows = (const char ***)calloc(rcnt, sizeof(char **));
            for (size_t i = 0; i < rcnt; i++)
            {
                char *dup = strdup(rows[i]);
                char *a = strtok(dup, " ");
                char *b = strtok(NULL, " ");
                char *c = strtok(NULL, " ");
                char **cells = (char **)calloc(3, sizeof(char *));
                cells[0] = strdup(a ? a : "-");
                cells[1] = strdup(b ? b : "-");
                cells[2] = strdup(c ? c : "-");
                trows[i] = (const char **)cells;
                free(dup);
            }
            cr_render_table("Access Requests", headers, 3, trows, rcnt);
            for (size_t i = 0; i < rcnt; i++)
            {
                for (int j = 0; j < 3; j++)
                    free((void *)trows[i][j]);
                free((void *)trows[i]);
            }
            free(trows);
        }
        else
        {
            // machine-friendly lines unchanged
            for (size_t i = 0; i < rcnt; i++)
            {
                fputs(rows[i], stdout);
                fputc('\n', stdout);
            }
        }
        for (size_t i = 0; i < rcnt; i++)
            free((void *)rows[i]);
        close(fd);
        return 0;
    }
    else if (streq(cmd, "APPROVE"))
    {
        const char *fname = argv[ai++];
        const char *who = argv[ai++];
        const char *flag = (ai < argc) ? argv[ai++] : "-R";
        if (!fname || !who)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "APPROVE %s %s %s %s", fname, who, user, flag);
        if (rc <= 0)
            return 1;
        printf("%s", resp);
        return 0;
    }
    else if (streq(cmd, "DENY"))
    {
        const char *fname = argv[ai++];
        const char *who = argv[ai++];
        if (!fname || !who)
        {
            usage(argv[0]);
            return 1;
        }
        int rc = nm_cmd(resp, sizeof(resp), "DENY %s %s %s", fname, who, user);
        if (rc <= 0)
            return 1;
        printf("%s", resp);
        return 0;
    }
    if (streq(cmd, "VIEW"))
    {
        // optional flags after VIEW: -a, -l (may be combined)
        const char *flag1 = (ai < argc && argv[ai][0] == '-') ? argv[ai++] : NULL;
        const char *flag2 = (ai < argc && argv[ai][0] == '-') ? argv[ai++] : NULL; // allow both
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        if (flag1 || flag2)
        {
            char flags[8];
            size_t fi = 0;
            flags[fi++] = '-';
            if (flag1 && strchr(flag1, 'a'))
                flags[fi++] = 'a';
            if (flag1 && strchr(flag1, 'l'))
                flags[fi++] = 'l';
            if (flag2 && strchr(flag2, 'a') && !strchr(flags, 'a'))
                flags[fi++] = 'a';
            if (flag2 && strchr(flag2, 'l') && !strchr(flags, 'l'))
                flags[fi++] = 'l';
            flags[fi] = '\0';
            if (fi > 1)
                snprintf(buf, sizeof(buf), "VIEW %s %s", flags, user);
            else
                snprintf(buf, sizeof(buf), "VIEW %s", user);
        }
        else
        {
            snprintf(buf, sizeof(buf), "VIEW %s", user);
        }
        net_writeline(fd, buf);
        // Collect lines and render nicely: simple list or boxed table for -l
        const char *lines[2048];
        size_t ln = 0;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (ln < 2048)
            {
                lines[ln++] = strdup(resp);
            }
        }
        int long_mode = 0;
        for (size_t i = 0; i < ln; i++)
        {
            if (strstr(lines[i], "FILENAME |"))
            {
                long_mode = 1;
                break;
            }
        }
        if (long_mode)
        {
            // Align VIEW -l with INFO: build rows using per-file INFO values
            size_t start = 0;
            for (size_t i = 0; i < ln; i++)
            {
                if (strstr(lines[i], "FILENAME |"))
                {
                    start = i + 1;
                    break;
                }
            }
            // Extract filenames from long lines (before first '|')
            size_t count = ln > start ? (ln - start) : 0;
            char **names = (char **)calloc(count, sizeof(char *));
            size_t ncount = 0;
            for (size_t i = start; i < ln; i++)
            {
                const char *line = lines[i];
                const char *bar = strchr(line, '|');
                size_t L = bar ? (size_t)(bar - line) : strlen(line);
                // trim trailing spaces
                while (L > 0 && (line[L - 1] == ' ' || line[L - 1] == '\t' || line[L - 1] == '\r' || line[L - 1] == '\n'))
                    L--;
                // skip leading spaces
                size_t s = 0;
                while (s < L && (line[s] == ' ' || line[s] == '\t'))
                    s++;
                size_t len = (L > s) ? (L - s) : 0;
                char *name = (char *)calloc(len + 1, 1);
                if (name && len)
                    memcpy(name, line + s, len);
                if (name)
                    names[ncount++] = name;
            }
            // Prepare table rows: Filename | Words | Chars | Last Access | Owner
            const char *headers[] = {"Filename", "Words", "Chars", "Last Access", "Owner"};
            const char ***rows = (const char ***)calloc(ncount, sizeof(char **));
            for (size_t i = 0; i < ncount; i++)
            {
                char info_resp[1024];
                if (nm_cmd(info_resp, sizeof(info_resp), "INFO %s %s", names[i], user) <= 0)
                {
                    // Fallback row with error markers
                    char **cells = (char **)calloc(5, sizeof(char *));
                    cells[0] = names[i]; // take ownership
                    cells[1] = strdup("-");
                    cells[2] = strdup("-");
                    cells[3] = strdup("-");
                    cells[4] = strdup("-");
                    rows[i] = (const char **)cells;
                    continue;
                }
                if (strncmp(info_resp, "OK", 2) != 0)
                {
                    char **cells = (char **)calloc(5, sizeof(char *));
                    cells[0] = names[i];
                    cells[1] = strdup("-");
                    cells[2] = strdup("-");
                    cells[3] = strdup("-");
                    cells[4] = strdup("-");
                    rows[i] = (const char **)cells;
                    continue;
                }
                // Tokenize INFO line to extract fields
                char buf2[1024];
                snprintf(buf2, sizeof(buf2), "%s", info_resp);
                char *tokens[64];
                size_t tcount = 0;
                char *p2 = buf2;
                while (*p2)
                {
                    while (*p2 == ' ' || *p2 == '\t' || *p2 == '\r' || *p2 == '\n')
                        p2++;
                    if (!*p2)
                        break;
                    char *startp = p2;
                    while (*p2 && *p2 != ' ' && *p2 != '\t' && *p2 != '\r' && *p2 != '\n')
                        p2++;
                    if (*p2)
                    {
                        *p2 = '\0';
                        p2++;
                    }
                    tokens[tcount++] = startp;
                    if (tcount >= 64)
                        break;
                }
                const char *owner = "-";
                const char *access = "-";
                const char *words_tok = NULL;
                const char *chars_tok = NULL;
                for (size_t t = 0; t < tcount; t++)
                {
                    if (strncmp(tokens[t], "owner=", 6) == 0)
                        owner = tokens[t] + 6;
                    else if (strncmp(tokens[t], "access=", 7) == 0)
                        access = tokens[t] + 7;
                    else if (strstr(tokens[t], "_words"))
                        words_tok = tokens[t];
                    else if (strstr(tokens[t], "_chars"))
                        chars_tok = tokens[t];
                }
                // Extract numeric prefix before '_' for words/chars if present
                char *words_val = NULL;
                char *chars_val = NULL;
                if (words_tok)
                {
                    const char *us = strchr(words_tok, '_');
                    size_t nlen = us ? (size_t)(us - words_tok) : strlen(words_tok);
                    words_val = (char *)calloc(nlen + 1, 1);
                    if (words_val && nlen)
                        memcpy(words_val, words_tok, nlen);
                }
                if (chars_tok)
                {
                    const char *us = strchr(chars_tok, '_');
                    size_t nlen = us ? (size_t)(us - chars_tok) : strlen(chars_tok);
                    chars_val = (char *)calloc(nlen + 1, 1);
                    if (chars_val && nlen)
                        memcpy(chars_val, chars_tok, nlen);
                }
                // Build row
                char **cells = (char **)calloc(5, sizeof(char *));
                cells[0] = names[i]; // take ownership
                cells[1] = words_val ? words_val : strdup("-");
                cells[2] = chars_val ? chars_val : strdup("-");
                cells[3] = strdup(access ? access : "-");
                cells[4] = strdup(owner ? owner : "-");
                rows[i] = (const char **)cells;
            }
            // Render
            cr_render_table("Files (detailed)", headers, 5, rows, ncount);
            // Free
            for (size_t i = 0; i < ncount; i++)
            {
                if (rows[i])
                {
                    // cells[0] (name) is already allocated in names and transferred here
                    for (int c = 1; c < 5; c++)
                    {
                        free((void *)rows[i][c]);
                    }
                    free((void *)rows[i][0]);
                    free((void *)rows[i]);
                }
            }
            free(rows);
            free(names);
        }
        else
        {
            size_t start = (ln && strncmp(lines[0], "OK", 2) == 0) ? 1 : 0;
            cr_render_view_simple(&lines[start], ln > start ? ln - start : 0);
        }
        for (size_t i = 0; i < ln; i++)
        {
            free((void *)lines[i]);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "LIST"))
    {
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        net_writeline(fd, "LIST");
        const char *items[512];
        size_t ic = 0;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (ic < 512)
            {
                items[ic++] = strdup(resp);
            }
        }
        cr_render_list("Clients", items, ic);
        for (size_t i = 0; i < ic; i++)
            free((void *)items[i]);
        close(fd);
        return 0;
    }
    else if (streq(cmd, "CLIENTS"))
    {
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        net_writeline(fd, "CLIENTS");
        const char *rows[1024];
        size_t rcnt = 0;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (rcnt < 1024)
            {
                rows[rcnt++] = strdup(resp);
            }
        }
        size_t start = (rcnt && strncmp(rows[0], "OK", 2) == 0) ? 1 : 0;
        cr_render_list("Search Results", &rows[start], rcnt > start ? rcnt - start : 0);
        for (size_t i = 0; i < rcnt; i++)
            free((void *)rows[i]);
        close(fd);
        return 0;
    }
    else if (streq(cmd, "SS"))
    {
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        net_writeline(fd, "SS");
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            fputs(resp, stdout);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "HEALTH"))
    {
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        net_writeline(fd, "HEALTH");
        const char *rows[256];
        size_t rcnt = 0;
        int ok = 0;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (!ok && strncmp(resp, "OK", 2) == 0)
            {
                ok = 1;
                continue;
            }
            if (rcnt < 256)
                rows[rcnt++] = strdup(resp);
        }
        if (PRETTY)
        {
            // Parse lines like: SS <addr> <UP|DOWN> since_ms=<num>
            const char *headers[] = {"Address", "Status", "Since(ms)"};
            const char ***trows = (const char ***)calloc(rcnt, sizeof(char **));
            for (size_t i = 0; i < rcnt; i++)
            {
                char *dup = strdup(rows[i]);
                // token 1: SS, 2: addr, 3: status, 4: since_ms=...
                strtok(dup, " \t");
                char *addr = strtok(NULL, " \t");
                char *stat = strtok(NULL, " \t");
                char *since = strtok(NULL, " \t");
                if (since && strncmp(since, "since_ms=", 9) == 0)
                    since += 9;
                char **cells = (char **)calloc(3, sizeof(char *));
                cells[0] = strdup(addr ? addr : "-");
                cells[1] = strdup(stat ? stat : "-");
                cells[2] = strdup(since ? since : "0");
                trows[i] = (const char **)cells;
                free(dup);
            }
            cr_render_table("SS Health", headers, 3, trows, rcnt);
            for (size_t i = 0; i < rcnt; i++)
            {
                for (int c = 0; c < 3; c++)
                    free((void *)trows[i][c]);
                free((void *)trows[i]);
            }
            free(trows);
        }
        else
        {
            for (size_t i = 0; i < rcnt; i++)
            {
                fputs(rows[i], stdout);
                fputc('\n', stdout);
            }
        }
        for (size_t i = 0; i < rcnt; i++)
            free((void *)rows[i]);
        close(fd);
        return 0;
    }
    else if (streq(cmd, "SEARCH"))
    {
        const char *prefix = argv[ai++];
        if (!prefix)
        {
            usage(argv[0]);
            return 1;
        }
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        snprintf(buf, sizeof(buf), "SEARCH %s", prefix);
        net_writeline(fd, buf);
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            fputs(resp, stdout);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "ERRORS"))
    {
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        net_writeline(fd, "ERRORS");
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            fputs(resp, stdout);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "EXEC"))
    {
        const char *fname = argv[ai++];
        if (!fname)
        {
            usage(argv[0]);
            return 1;
        }
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        snprintf(buf, sizeof(buf), "EXEC %s %s", fname, user);
        net_writeline(fd, buf);
        int first = 1;
        while (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (strncmp(resp, "END", 3) == 0)
                break;
            if (first)
            {
                if (strncmp(resp, "OK", 2) == 0)
                    cr_info("EXEC Output:");
                else
                    cr_error(resp);
                first = 0;
                continue;
            }
            fputs(resp, stdout);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "READ") || streq(cmd, "STREAM") || streq(cmd, "WRITE") || streq(cmd, "UNDO") || streq(cmd, "CHECKPOINT") || streq(cmd, "VIEWCHECKPOINT") || streq(cmd, "LISTCHECKPOINTS") || streq(cmd, "REVERT"))
    {
        const char *fname = argv[ai++];
        if (!fname)
        {
            usage(argv[0]);
            return 1;
        }
        char op[32];
        snprintf(op, sizeof(op), "%s", cmd);
        int rc = nm_cmd(resp, sizeof(resp), "LOOKUP %s %s %s", op, fname, user);
        if (rc <= 0)
            return 1;
        if (strncmp(resp, "OK ", 3) != 0)
        {
            printf("%s", resp);
            return 1;
        }
        char ss_addr[128], ticket[256];
        if (sscanf(resp + 3, "%127s %255s", ss_addr, ticket) < 2)
            return 1;
        const char *ss_target = (SS_ADDR_OVERRIDE && *SS_ADDR_OVERRIDE) ? SS_ADDR_OVERRIDE : ss_addr;
        int fd = ss_connect(ss_target);
        if (fd < 0)
        {
            fprintf(stderr, "connect SS (%s): %s\n", ss_target, strerror(errno));
            return 1;
        }
        if (PRETTY)
        {
            char ibuf[192];
            snprintf(ibuf, sizeof(ibuf), "Using SS: %s", ss_target);
            cr_info(ibuf);
        }
        if (streq(cmd, "READ"))
        {
            char line[1024];
            char buf[512];
            snprintf(buf, sizeof(buf), "READ %s %s", ticket, fname);
            net_writeline(fd, buf);
            if (net_readline(fd, line, sizeof(line)) > 0 && strncmp(line, "OK", 2) == 0)
            {
                if (PRETTY)
                    cr_info("File Content:");
                while (net_readline(fd, line, sizeof(line)) > 0)
                {
                    if (strncmp(line, "END", 3) == 0)
                        break;
                    fputs(line, stdout);
                }
            }
            else
            {
                if (PRETTY)
                    cr_error(line);
                else
                    fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "STREAM"))
        {
            char line[1024];
            char buf[512];
            int broke = 0;
            int printed_any = 0;
            snprintf(buf, sizeof(buf), "STREAM %s %s", ticket, fname);
            net_writeline(fd, buf);
            if (net_readline(fd, line, sizeof(line)) > 0 && strncmp(line, "OK", 2) == 0)
            {
                if (PRETTY)
                    cr_info("Streaming:");
                while (1)
                {
                    int r = net_readline(fd, line, sizeof(line));
                    if (r <= 0)
                    {
                        broke = 1;
                        break;
                    }
                    if (strncmp(line, "STOP", 4) == 0)
                        break;
                    size_t L = strlen(line);
                    while (L > 0 && (line[L - 1] == '\n' || line[L - 1] == '\r'))
                    {
                        line[--L] = '\0';
                    }
                    if (L > 0)
                    {
                        fputs(line, stdout);
                        fputc(' ', stdout);
                        fflush(stdout);
                        printed_any = 1;
                    }
                }
                if (printed_any)
                {
                    fputc('\n', stdout);
                }
                if (broke)
                {
                    if (PRETTY)
                        cr_error("ss_down_mid_stream");
                    else
                        fputs("ERROR ss_down_mid_stream\n", stdout);
                }
            }
            else
            {
                if (PRETTY)
                    cr_error(line);
                else
                    fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "WRITE"))
        {
            if (ai >= argc)
            {
                fprintf(stderr, "Need sentence index after WRITE\n");
                return 1;
            }
            int sidx = atoi(argv[ai++]);
            char buf[512];
            snprintf(buf, sizeof(buf), "WRITE %s %s %d", ticket, fname, sidx);
            net_writeline(fd, buf);
            char line[1024];
            int commit_printed = 0;
            net_readline(fd, line, sizeof(line));
            if (strncmp(line, "OK", 2) != 0)
            {
                fputs(line, stdout);
                close(fd);
                return 1;
            }
            // Read stdin lines until ETIRW and forward
            while (fgets(line, sizeof(line), stdin))
            {
                net_writeline(fd, line);
                if (strncmp(line, "ETIRW", 5) == 0)
                    break;
            }
            // Drain intermediate OK APPLIED lines until final OK COMMIT or ERR
            while (net_readline(fd, line, sizeof(line)) > 0)
            {
                if (strncmp(line, "OK COMMIT", 9) == 0)
                {
                    if (PRETTY)
                    {
                        cr_success("OK");
                    }
                    else
                    {
                        fputs(line, stdout);
                    }
                    commit_printed = 1;
                    break;
                }
                if (strncmp(line, "ERR", 3) == 0)
                {
                    if (PRETTY)
                    {
                        cr_error(line);
                    }
                    else
                    {
                        fputs(line, stdout);
                    }
                    commit_printed = 1;
                    break;
                }
            }
            if (!commit_printed)
            {
                if (PRETTY)
                    cr_error("missing_commit");
                else
                    fputs("OK COMMIT\n", stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "UNDO"))
        {
            char buf[512];
            snprintf(buf, sizeof(buf), "UNDO %s %s", ticket, fname);
            net_writeline(fd, buf);
            char line[256];
            net_readline(fd, line, sizeof(line));
            if (PRETTY)
            {
                if (strncmp(line, "OK", 2) == 0)
                    cr_success("OK");
                else
                    cr_error(line);
            }
            else
            {
                fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "CHECKPOINT"))
        {
            const char *label = argv[ai++];
            if (!label)
            {
                fprintf(stderr, "Need label after CHECKPOINT\n");
                close(fd);
                return 1;
            }
            char buf[512];
            snprintf(buf, sizeof(buf), "CHECKPOINT %s %s %s", ticket, fname, label);
            net_writeline(fd, buf);
            char line[256];
            net_readline(fd, line, sizeof(line));
            if (PRETTY)
            {
                if (strncmp(line, "OK", 2) == 0)
                    cr_success("OK");
                else
                    cr_error(line);
            }
            else
            {
                fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "VIEWCHECKPOINT"))
        {
            const char *label = argv[ai++];
            if (!label)
            {
                fprintf(stderr, "Need label after VIEWCHECKPOINT\n");
                close(fd);
                return 1;
            }
            char line[1024];
            char buf[512];
            snprintf(buf, sizeof(buf), "VIEWCHECKPOINT %s %s %s", ticket, fname, label);
            net_writeline(fd, buf);
            if (net_readline(fd, line, sizeof(line)) > 0 && strncmp(line, "OK", 2) == 0)
            {
                if (PRETTY)
                    cr_info("Checkpoint Content:");
                while (net_readline(fd, line, sizeof(line)) > 0)
                {
                    if (strncmp(line, "END", 3) == 0)
                        break;
                    fputs(line, stdout);
                }
            }
            else
            {
                if (PRETTY)
                    cr_error(line);
                else
                    fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "LISTCHECKPOINTS"))
        {
            char line[1024];
            char buf[512];
            snprintf(buf, sizeof(buf), "LISTCHECKPOINTS %s %s", ticket, fname);
            net_writeline(fd, buf);
            if (net_readline(fd, line, sizeof(line)) > 0 && strncmp(line, "OK", 2) == 0)
            {
                if (PRETTY)
                {
                    // Build a table: Tag | Modified | Size
                    const char *headers[] = {"Tag", "Modified", "Size"};
                    const char ***rows = NULL;
                    size_t rcnt = 0, cap = 0;
                    while (net_readline(fd, line, sizeof(line)) > 0)
                    {
                        if (strncmp(line, "END", 3) == 0)
                            break;
                        // Trim CR/LF
                        size_t L = strlen(line);
                        while (L > 0 && (line[L - 1] == '\n' || line[L - 1] == '\r'))
                            line[--L] = '\0';
                        char *dup = strdup(line);
                        if (!dup)
                            continue;
                        char *tag = strtok(dup, "|");
                        char *mod = strtok(NULL, "|");
                        char *sz = strtok(NULL, "|");
                        if (rcnt == cap)
                        {
                            size_t ncap = cap ? cap * 2 : 16;
                            const char ***tmp = (const char ***)realloc(rows, ncap * sizeof(char **));
                            if (!tmp)
                            {
                                free(dup);
                                break;
                            }
                            rows = tmp;
                            cap = ncap;
                        }
                        char **cells = (char **)calloc(3, sizeof(char *));
                        cells[0] = strdup(tag ? tag : "-");
                        cells[1] = strdup(mod ? mod : "-");
                        cells[2] = strdup(sz ? sz : "-");
                        rows[rcnt++] = (const char **)cells;
                        free(dup);
                    }
                    cr_render_table("Checkpoints", headers, 3, rows, rcnt);
                    for (size_t i = 0; i < rcnt; i++)
                    {
                        for (int c = 0; c < 3; c++)
                            free((void *)rows[i][c]);
                        free((void *)rows[i]);
                    }
                    free(rows);
                }
                else
                {
                    while (net_readline(fd, line, sizeof(line)) > 0)
                    {
                        if (strncmp(line, "END", 3) == 0)
                            break; // Only print tag (compat). Metadata is after '|'
                        // Trim to tag before '|', and ensure newline
                        char *bar = strchr(line, '|');
                        if (bar)
                        {
                            *bar = '\0';
                        }
                        // Remove any trailing CR/LF just in case
                        size_t L = strlen(line);
                        while (L > 0 && (line[L - 1] == '\n' || line[L - 1] == '\r'))
                            line[--L] = '\0';
                        fputs(line, stdout);
                        fputc('\n', stdout);
                    }
                }
            }
            else
            {
                if (PRETTY)
                    cr_error(line);
                else
                    fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
        else if (streq(cmd, "REVERT"))
        {
            const char *label = argv[ai++];
            if (!label)
            {
                fprintf(stderr, "Need label after REVERT\n");
                close(fd);
                return 1;
            }
            char buf[512];
            snprintf(buf, sizeof(buf), "REVERT %s %s %s", ticket, fname, label);
            net_writeline(fd, buf);
            char line[256];
            net_readline(fd, line, sizeof(line));
            if (PRETTY)
            {
                if (strncmp(line, "OK", 2) == 0)
                    cr_success("OK");
                else
                    cr_error(line);
            }
            else
            {
                fputs(line, stdout);
            }
            close(fd);
            return 0;
        }
    }
    else if (streq(cmd, "INFO"))
    {
        const char *fname = argv[ai++];
        if (!fname)
        {
            usage(argv[0]);
            return 1;
        }
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        snprintf(buf, sizeof(buf), "INFO %s %s", fname, user);
        net_writeline(fd, buf);
        if (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (PRETTY)
                cr_render_info_kv(resp);
            else
                fputs(resp, stdout);
        }
        close(fd);
        return 0;
    }
    else if (streq(cmd, "DELETE"))
    {
        const char *fname = argv[ai++];
        if (!fname)
        {
            usage(argv[0]);
            return 1;
        }
        int fd = net_connect(NM_HOST, NM_PORT);
        if (fd < 0)
            return 1;
        char buf[256];
        snprintf(buf, sizeof(buf), "DELETE %s %s", fname, user);
        net_writeline(fd, buf);
        if (net_readline(fd, resp, sizeof(resp)) > 0)
        {
            if (PRETTY)
            {
                if (strncmp(resp, "OK", 2) == 0)
                    cr_success("OK");
                else
                    cr_error(resp);
            }
            else
            {
                fputs(resp, stdout);
            }
        }
        close(fd);
        return 0;
    }
    fprintf(stderr, "Unknown command: %s\n", cmd);
    return 1;
}

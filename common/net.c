#include "net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static int set_reuse(int fd)
{
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, sizeof(yes));
#endif
    return 0;
}

int net_listen(const char *host, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    set_reuse(fd);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = host ? inet_addr(host) : INADDR_ANY;
    if (sa.sin_addr.s_addr == INADDR_NONE)
        sa.sin_addr.s_addr = INADDR_ANY;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
    {
        close(fd);
        return -1;
    }
    if (listen(fd, 128) < 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

int net_accept(int lfd)
{
    return accept(lfd, NULL, NULL);
}

int net_connect(const char *host, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) <= 0)
    {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

int net_readline(int fd, char *buf, size_t cap)
{
    size_t off = 0;
    while (off + 1 < cap)
    {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n <= 0)
            return (off == 0) ? -1 : (int)off;
        if (c == '\r')
            continue;
        buf[off++] = c;
        if (c == '\n')
            break;
    }
    if (off == 0)
        return -1;
    buf[off] = '\0';
    return (int)off;
}

int net_writeline(int fd, const char *s)
{
    size_t len = strlen(s);
    ssize_t n = write(fd, s, len);
    if (n < 0)
        return -1;
    if (len == 0 || s[len - 1] != '\n')
    {
        if (write(fd, "\n", 1) != 1)
            return -1;
        return (int)(n + 1);
    }
    return (int)n;
}

int net_writef(int fd, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n >= sizeof(buf))
        n = (int)sizeof(buf) - 1;
    return net_writeline(fd, buf);
}

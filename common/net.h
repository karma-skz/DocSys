#ifndef COMMON_NET_H
#define COMMON_NET_H

#include <stddef.h>

int net_listen(const char *host, int port);  // returns fd or -1
int net_accept(int lfd);                     // returns client fd or -1
int net_connect(const char *host, int port); // returns fd or -1

// Line I/O (LF-terminated). Returns bytes read/written or -1.
int net_readline(int fd, char *buf, size_t cap);
int net_writeline(int fd, const char *s);
int net_writef(int fd, const char *fmt, ...);

#endif // COMMON_NET_H

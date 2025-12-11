#include "net_proto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len)
    {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len)
    {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1; // EOF
        off += (size_t)n;
    }
    return 0;
}

int send_json_frame(int fd, const char *json, size_t len)
{
    uint32_t nlen = (uint32_t)len;
    uint32_t be_len = htonl(nlen);
    if (write_all(fd, &be_len, sizeof(be_len)) < 0)
        return -1;
    if (len == 0)
        return 0;
    return write_all(fd, json, len);
}

int recv_json_frame(int fd, char *buf, size_t cap, size_t *out_len)
{
    uint32_t be_len = 0;
    if (read_all(fd, &be_len, sizeof(be_len)) < 0)
        return -1;
    uint32_t nlen = ntohl(be_len);
    if (nlen > cap)
    {
        // Drain and fail
        size_t to_drain = nlen;
        char scratch[512];
        while (to_drain > 0)
        {
            size_t chunk = to_drain > sizeof(scratch) ? sizeof(scratch) : to_drain;
            ssize_t r = read(fd, scratch, chunk);
            if (r <= 0)
                break;
            to_drain -= (size_t)r;
        }
        errno = EMSGSIZE;
        return -1;
    }
    if (nlen == 0)
    {
        if (out_len)
            *out_len = 0;
        return 0;
    }
    if (read_all(fd, buf, nlen) < 0)
        return -1;
    if (out_len)
        *out_len = nlen;
    return 0;
}

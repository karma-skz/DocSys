#ifndef COMMON_NET_PROTO_H
#define COMMON_NET_PROTO_H

#include <stddef.h>
#include <stdint.h>

// Simple length-prefixed JSON framing over a stream socket.
int send_json_frame(int fd, const char *json, size_t len);
int recv_json_frame(int fd, char *buf, size_t cap, size_t *out_len);

#endif // COMMON_NET_PROTO_H

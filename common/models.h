#ifndef COMMON_MODELS_H
#define COMMON_MODELS_H

#include <stdint.h>

typedef struct {
    char id[32]; // e.g., "f0001"
} FileId;

typedef struct {
    char user[64];
    char file[32];
    uint32_t perms; // bitmask: 1=READ, 2=WRITE, 4=STREAM
    uint64_t exp_unix; // expiry
    char sig[64];
} Ticket;

#endif // COMMON_MODELS_H

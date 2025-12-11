#ifndef COMMON_AUTH_H
#define COMMON_AUTH_H

#include <stdint.h>

#define PERM_READ 0x1
#define PERM_WRITE 0x2
#define PERM_STREAM 0x4

// Create ticket: user|file|perms|exp|sig; returns 0 on success
int auth_make_ticket(const char *user, const char *file, uint32_t perms, uint32_t ttl_secs, char *out, int out_sz);
// Verify: returns 0 if ok and fills perms and user/file if non-null; else <0
int auth_verify_ticket(const char *ticket, char *user_out, int user_sz, char *file_out, int file_sz, uint32_t *perms_out);

// Demo password helpers (salted FNV-1a 64-bit). Not cryptographically strong.
int auth_generate_salt(char *out, int out_sz);
int auth_hash_password(const char *password, const char *salt, char *out_hex, int out_sz);

#endif // COMMON_AUTH_H

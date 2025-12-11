#ifndef COMMON_ERRORS_H
#define COMMON_ERRORS_H

// Unified error codes (spec-style)
// 1000: OK
// 200x: Error classes
typedef enum {
    OK = 1000,
    ERR_NOAUTH = 2001,       // auth required or unauthorized
    ERR_NOACCESS = 2002,     // no read/write access
    ERR_NOTFOUND = 2003,
    ERR_LOCKED = 2004,
    ERR_BADINDEX = 2005,
    ERR_INTERNAL = 2006,
    ERR_UNAVAILABLE = 2007,
    ERR_CONFLICT = 2008,
    ERR_BADREQ = 2010        // generic bad request
} ErrorCode;

#endif // COMMON_ERRORS_H

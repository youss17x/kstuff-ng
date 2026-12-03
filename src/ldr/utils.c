#include "utils.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

typedef struct {
    char unused[45];
    char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);

void notify(const char* fmt, ...) {
    notify_request_t req = {};
    va_list args;
    va_start(args, fmt);
    vsnprintf(req.message, sizeof(req.message) - 1, fmt, args);
    va_end(args);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);

    va_list args2;
    va_start(args2, fmt);
    vprintf(fmt, args2);
    printf("\n");
    va_end(args2);
    fflush(stdout);
}

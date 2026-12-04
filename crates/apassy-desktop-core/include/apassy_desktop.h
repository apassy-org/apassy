// The C interface of the Apassy desktop backend (crates/apassy-desktop-core, ADR 0050).
#ifndef APASSY_DESKTOP_H
#define APASSY_DESKTOP_H

typedef struct ApassyDesktopHost ApassyDesktopHost;

// Start the backend. NULL when it could not start. Call once.
ApassyDesktopHost *apassy_desktop_start(void);
// One JSON call. The answer is never NULL: free it with apassy_desktop_free_string.
char *apassy_desktop_call(const ApassyDesktopHost *host, const char *request);
// Erase and free an answer.
void apassy_desktop_free_string(char *answer);
// Lock the vault and stop the backend, after every call ended.
void apassy_desktop_stop(ApassyDesktopHost *host);

#endif

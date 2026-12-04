// The C interface of the Apassy desktop backend (crates/apassy-desktop-core, ADR 0050).
#ifndef APASSY_DESKTOP_H
#define APASSY_DESKTOP_H

typedef struct ApassyDesktopHost ApassyDesktopHost;

// Called on the backend thread when the window should read `state` again.
typedef void (*ApassyDesktopWake)(void *context);

// Start the backend. NULL when it could not start. Call once. `wake` may be NULL;
// `context` is passed back to it and must stay valid until apassy_desktop_stop returns.
ApassyDesktopHost *apassy_desktop_start(ApassyDesktopWake wake, void *context);
// One JSON call. The answer is never NULL: free it with apassy_desktop_free_string.
char *apassy_desktop_call(const ApassyDesktopHost *host, const char *request);
// Erase and free an answer.
void apassy_desktop_free_string(char *answer);
// Lock the vault and stop the backend, after every call ended.
void apassy_desktop_stop(ApassyDesktopHost *host);
// The `apassy` command line of the app's executable (main's argc and argv, the program
// name first). Hardens the process first. Returns the exit status; exit with it.
int apassy_desktop_cli_main(int argc, char **argv);

#endif

#ifndef APASSY_MAC_CORE_H
#define APASSY_MAC_CORE_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ApassyMac ApassyMac;

/* Copy event_json before the callback returns. Callbacks run on a Rust thread.
 * Return promptly and schedule any calls to this library on another thread. */
typedef void (*ApassyMacEvent)(void *ctx, const char *event_json);
/* Reserved for S2. S1 does not call it. */
typedef void (*ApassyMacOwnerCheck)(void *ctx, const char *check_json);

/* Returns NULL on bad config. Keep ctx alive until apassy_mac_free returns. */
ApassyMac *apassy_mac_new(const char *config_json, ApassyMacEvent on_event,
                         ApassyMacOwnerCheck on_owner_check, void *ctx);
/* Thread-safe and may block. The reply is always non-NULL. */
char *apassy_mac_call(ApassyMac *mac, const char *request_json);
/* Erases and frees a reply. NULL is permitted. */
void apassy_mac_free_string(char *s);
/* Stop the host and callbacks after every call ends. NULL is permitted. */
void apassy_mac_free(ApassyMac *mac);

#ifdef __cplusplus
}
#endif

#endif

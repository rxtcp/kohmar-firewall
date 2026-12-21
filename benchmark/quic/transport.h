#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uintptr_t KohmarQuic;
enum { KOHMAR_QUIC_TELEMETRY = 1, KOHMAR_QUIC_COMMANDS = 2, KOHMAR_QUIC_BODY_LIMIT = 1048576 };

int kohmar_quic_probe(void);
KohmarQuic kohmar_quic_server(const char *ca, const char *certificate, const char *key, int *port);
KohmarQuic kohmar_quic_client(const char *ca, const char *certificate, const char *key);
int kohmar_quic_connect(KohmarQuic, int port, int resume);
int kohmar_quic_connected(KohmarQuic, int timeout_ms, int *session, int *resumed);
int kohmar_quic_ticket_ready(KohmarQuic, int timeout_ms);
void kohmar_quic_disconnect(KohmarQuic);
int64_t kohmar_quic_request(KohmarQuic, int lane, void *body, int size);
// Read functions return bytes, zero on a bounded wait, or -1 on failure.
int kohmar_quic_reply(KohmarQuic, int64_t request, void *output, int capacity, int timeout_ms, int64_t *stream_id);
int kohmar_quic_receive(KohmarQuic, int lane, void *output, int capacity, int timeout_ms, int64_t *request,
                        int64_t *stream_id, int *session, int *resumed);
int kohmar_quic_respond(KohmarQuic, int64_t request, void *body, int size);
void kohmar_quic_abort(KohmarQuic, int64_t request);
void kohmar_quic_close(KohmarQuic);

#ifdef __cplusplus
}
#endif

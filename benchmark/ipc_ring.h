#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define KOHMAR_RING_NOEXCEPT noexcept
#else
#define KOHMAR_RING_NOEXCEPT
#endif

#define KOHMAR_RING_EXPORT __attribute__((visibility("default")))

enum kohmar_ring_status {
  KOHMAR_RING_OK = 0,
  KOHMAR_RING_TIMEOUT = 1,
  KOHMAR_RING_INVALID = 2,
  KOHMAR_RING_SYSTEM = 3,
  KOHMAR_RING_STALE = 4,
};

enum kohmar_ring_role { KOHMAR_RING_CPP = 0, KOHMAR_RING_JAVA = 1 };

typedef struct kohmar_ring kohmar_ring;

KOHMAR_RING_EXPORT uint32_t kohmar_ring_abi(void) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT int32_t kohmar_ring_create(const char *path, uint32_t generation) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT int32_t kohmar_ring_open(const char *path, uint32_t generation, uint32_t role,
                                            kohmar_ring **handle) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT void kohmar_ring_close(kohmar_ring *handle) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT int32_t kohmar_ring_destroy(const char *path, uint32_t generation) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT int32_t kohmar_ring_send(kohmar_ring *handle, const void *input, uint32_t length,
                                            uint32_t timeout_ms, uint64_t *publication) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT int32_t kohmar_ring_receive(kohmar_ring *handle, void *output, uint32_t capacity,
                                               uint32_t timeout_ms, uint32_t *length,
                                               uint64_t *publication) KOHMAR_RING_NOEXCEPT;
KOHMAR_RING_EXPORT uint32_t kohmar_ring_peak(const kohmar_ring *handle) KOHMAR_RING_NOEXCEPT;

#ifdef __cplusplus
}
#endif

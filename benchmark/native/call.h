#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define KOHMAR_CALL_NOEXCEPT noexcept
#else
#define KOHMAR_CALL_NOEXCEPT
#endif

#define KOHMAR_CALL_EXPORT __attribute__((visibility("default")))

enum kohmar_call_status {
  KOHMAR_CALL_OK = 0,
  KOHMAR_CALL_VERSION = 1,
  KOHMAR_CALL_INPUT = 2,
  KOHMAR_CALL_OUTPUT = 3,
  KOHMAR_CALL_MEMORY = 4,
};

KOHMAR_CALL_EXPORT uint32_t kohmar_call_abi(void) KOHMAR_CALL_NOEXCEPT;
KOHMAR_CALL_EXPORT int32_t kohmar_call_empty(uint32_t version) KOHMAR_CALL_NOEXCEPT;
KOHMAR_CALL_EXPORT int32_t kohmar_call_sum(uint32_t version, const uint8_t *input, uint32_t width,
                                           uint32_t elements, uint8_t *output,
                                           uint32_t capacity) KOHMAR_CALL_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#include "call.h"

#include <cstdlib>

namespace {
#ifdef KOHMAR_CALL_WRONG_ABI
constexpr uint32_t abi = 2;
#else
constexpr uint32_t abi = 1;
#endif
constexpr uint32_t maxWidth = 65536;
constexpr uint32_t maxElements = 64;
constexpr uint32_t resultBytes = 8;
} // namespace

uint32_t kohmar_call_abi() noexcept { return abi; }

int32_t kohmar_call_empty(uint32_t version) noexcept {
  return version == abi ? KOHMAR_CALL_OK : KOHMAR_CALL_VERSION;
}

int32_t kohmar_call_sum(uint32_t version, const uint8_t *input, uint32_t width, uint32_t elements,
                        uint8_t *output, uint32_t capacity) noexcept {
  if (version != abi)
    return KOHMAR_CALL_VERSION;
  if (width > maxWidth || !elements || elements > maxElements || (width && !input))
    return KOHMAR_CALL_INPUT;
  if (!output || capacity < elements * resultBytes)
    return KOHMAR_CALL_OUTPUT;
  for (uint32_t i = 0; i < elements; ++i) {
    uint64_t sum = 0;
    for (uint32_t j = 0; j < width; ++j)
      sum += input[i * width + j];
    for (uint32_t j = 0; j < resultBytes; ++j)
      output[i * resultBytes + j] = uint8_t(sum >> (8 * j));
  }
  return KOHMAR_CALL_OK;
}

#ifdef KOHMAR_CALL_CRASH_FIXTURE
extern "C" KOHMAR_CALL_EXPORT void kohmar_call_crash_fixture() noexcept { std::abort(); }
#endif

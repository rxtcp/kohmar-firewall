#include "call.h"

#include <jni.h>
#include <limits>
#include <new>
#include <vector>

namespace {
constexpr jint maxWidth = 65536;
constexpr jint maxElements = 64;

bool valid(jint width, jint elements) {
  return width >= 0 && width <= maxWidth && elements >= 1 && elements <= maxElements;
}

struct Buffer {
  uint8_t *address{};
  uint32_t available{};
};

Buffer direct(JNIEnv *env, jobject buffer, jint offset) {
  if (!buffer || offset < 0)
    return {};
  const auto size = env->GetDirectBufferCapacity(buffer);
  auto *bytes = static_cast<uint8_t *>(env->GetDirectBufferAddress(buffer));
  if (!bytes || size < offset || size - offset > std::numeric_limits<uint32_t>::max())
    return {};
  return {bytes + offset, uint32_t(size - offset)};
}
} // namespace

extern "C" JNIEXPORT jint JNICALL Java_org_kohmar_agent_NativeJni_abi(JNIEnv *, jclass) {
  return jint(kohmar_call_abi());
}

extern "C" JNIEXPORT jint JNICALL Java_org_kohmar_agent_NativeJni_empty(JNIEnv *, jclass, jint version) {
  return kohmar_call_empty(uint32_t(version));
}

extern "C" JNIEXPORT jint JNICALL Java_org_kohmar_agent_NativeJni_array(JNIEnv *env, jclass, jint version,
                                                                        jbyteArray input, jint offset,
                                                                        jint width, jobject output,
                                                                        jint outputOffset) {
  if (kohmar_call_empty(uint32_t(version)) != KOHMAR_CALL_OK)
    return KOHMAR_CALL_VERSION;
  if (!input || !valid(width, 1) || offset < 0 || offset > env->GetArrayLength(input) - width)
    return KOHMAR_CALL_INPUT;
  const auto target = direct(env, output, outputOffset);
  if (target.available < 8)
    return KOHMAR_CALL_OUTPUT;
  try {
    std::vector<jbyte> copy(width);
    if (width) {
      env->GetByteArrayRegion(input, offset, width, copy.data());
      if (env->ExceptionCheck())
        return KOHMAR_CALL_INPUT;
    }
    return kohmar_call_sum(uint32_t(version), reinterpret_cast<const uint8_t *>(copy.data()), uint32_t(width),
                           1, target.address, target.available);
  } catch (const std::bad_alloc &) {
    return KOHMAR_CALL_MEMORY;
  }
}

extern "C" JNIEXPORT jint JNICALL Java_org_kohmar_agent_NativeJni_buffer(JNIEnv *env, jclass, jint version,
                                                                         jobject input, jint offset,
                                                                         jint width, jint elements,
                                                                         jobject output, jint outputOffset) {
  if (kohmar_call_empty(uint32_t(version)) != KOHMAR_CALL_OK)
    return KOHMAR_CALL_VERSION;
  if (!valid(width, elements))
    return KOHMAR_CALL_INPUT;
  const auto source = direct(env, input, offset);
  if (!source.address || source.available < uint32_t(width * elements))
    return KOHMAR_CALL_INPUT;
  const auto target = direct(env, output, outputOffset);
  return kohmar_call_sum(uint32_t(version), source.address, uint32_t(width), uint32_t(elements),
                         target.address, target.available);
}

#ifdef KOHMAR_CALL_CRASH_FIXTURE
extern "C" void kohmar_call_crash_fixture() noexcept;
extern "C" JNIEXPORT void JNICALL Java_org_kohmar_agent_NativeJni_crashFixture(JNIEnv *, jclass) {
  kohmar_call_crash_fixture();
}
#endif

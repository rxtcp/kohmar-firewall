#ifndef ADS_PACKET_RING_H
#define ADS_PACKET_RING_H

#include "structs.h"
#include <atomic>
#include <cerrno>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

struct NewPacketHeader {
  int flagReady;
  int size;
};

static_assert(sizeof(NewPacketHeader) + ADS_CAPTURE_BYTES <= ADS_FRAME_SEQUENCE_OFFSET,
              "Ring payload overlaps the trailer");

class PacketRingReader {
public:
  PacketRingReader(char *memory, int frameCount)
      : memory(memory), control(reinterpret_cast<const AdsRingControl *>(memory)),
        capacity(frameCount > 1 ? frameCount - 1 : 0) {}

  bool compatible() const {
    return capacity != 0 && __atomic_load_n(&control->version, __ATOMIC_ACQUIRE) == ADS_RING_VERSION;
  }

  static size_t mappingSize(int descriptor) {
    struct stat status{};
    if (fstat(descriptor, &status) < 0)
      return 0;
    if (S_ISREG(status.st_mode) && status.st_size >= ADS_FRAME_BYTES * 2 &&
        status.st_size <= ADS_MAX_RING_BYTES && status.st_size % ADS_FRAME_BYTES == 0)
      return status.st_size; // Recorded rings use the file length.

    AdsRingInfo info{};
    ssize_t length;
    do {
      length = read(descriptor, &info, sizeof(info));
    } while (length < 0 && errno == EINTR);
    if (length < 0)
      return 0;
    if (length != sizeof(info) || info.version != ADS_RING_VERSION ||
        info.bytes < ADS_FRAME_BYTES * 2 || info.bytes > ADS_MAX_RING_BYTES ||
        info.bytes % ADS_FRAME_BYTES != 0) {
      errno = EPROTO;
      return 0;
    }
    return info.bytes;
  }

  __u64 publishedSequence() const {
    return readCounter(control->sequence);
  }

  __u64 producerLosses() const {
    return readCounter(control->dropped);
  }

  template <typename Receive>
  __u64 readAvailable(const std::atomic<bool> &stopping, Receive receive) {
    const auto published = publishedSequence();
    if (!capacity || published < consumed)
      return 0;
    __u64 skipped = 0;
    if (published - consumed > capacity) {
      skipped = published - consumed - capacity;
      consumed = published - capacity;
    }

    while (consumed < published && !stopping) {
      const auto sequence = ++consumed;
      auto *frame = memory + (1 + (sequence - 1) % capacity) * ADS_FRAME_BYTES;
      auto *header = reinterpret_cast<NewPacketHeader *>(frame);
      int expected = 1;
      if (!__atomic_compare_exchange_n(&header->flagReady, &expected, 2, false,
                                       __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        ++skipped;
        continue;
      }

      __u64 frameSequence;
      std::memcpy(&frameSequence, frame + ADS_FRAME_SEQUENCE_OFFSET, sizeof(frameSequence));
      if (frameSequence != sequence) {
        // The producer has already reused this slot. Preserve the newer frame.
        __atomic_store_n(&header->flagReady, 1, __ATOMIC_RELEASE);
        ++skipped;
        continue;
      }

      const int size = header->size;
      if (size > 0 && size <= ADS_CAPTURE_BYTES) {
        AdsCaptureInfo info;
        std::memcpy(&info, frame + ADS_FRAME_BYTES - sizeof(info), sizeof(info));
        receive(reinterpret_cast<const char *>(header + 1), size, info, sequence);
      } else {
        ++skipped;
      }
      __atomic_store_n(&header->flagReady, 0, __ATOMIC_RELEASE);
    }
    return skipped;
  }

private:
  __u64 readCounter(const AdsRingCounter &counter) const {
    // The writer serializes publication. Readers can use native-size atomics
    // even on architectures without a shared lock-free 64-bit load.
    for (;;) {
      const auto version = __atomic_load_n(&control->publication, __ATOMIC_ACQUIRE);
      if (version & 1)
        continue;
      const auto low = __atomic_load_n(&counter.low, __ATOMIC_RELAXED);
      const auto high = __atomic_load_n(&counter.high, __ATOMIC_RELAXED);
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      if (version == __atomic_load_n(&control->publication, __ATOMIC_RELAXED))
        return (__u64(high) << 32) | low;
    }
  }

  char *memory;
  const AdsRingControl *control;
  const __u64 capacity;
  __u64 consumed = 0;
};

#endif

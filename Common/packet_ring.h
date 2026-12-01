#ifndef ADS_PACKET_RING_H
#define ADS_PACKET_RING_H

#include "structs.h"
#include <atomic>
#include <cstring>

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

  __u64 publishedSequence() const {
    return __atomic_load_n(&control->sequence, __ATOMIC_ACQUIRE);
  }

  template <typename Receive>
  void readAvailable(const std::atomic<bool> &stopping, Receive receive) {
    const auto published = publishedSequence();
    if (published - consumed > capacity)
      consumed = published - capacity;

    while (consumed < published && !stopping) {
      const auto sequence = ++consumed;
      auto *frame = memory + (1 + (sequence - 1) % capacity) * ADS_FRAME_BYTES;
      auto *header = reinterpret_cast<NewPacketHeader *>(frame);
      int expected = 1;
      if (!__atomic_compare_exchange_n(&header->flagReady, &expected, 2, false,
                                       __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        continue;

      __u64 frameSequence;
      std::memcpy(&frameSequence, frame + ADS_FRAME_SEQUENCE_OFFSET, sizeof(frameSequence));
      if (frameSequence != sequence) {
        // The producer has already reused this slot. Preserve the newer frame.
        __atomic_store_n(&header->flagReady, 1, __ATOMIC_RELEASE);
        continue;
      }

      const int size = header->size;
      if (size > 0 && size <= ADS_CAPTURE_BYTES) {
        AdsCaptureInfo info;
        std::memcpy(&info, frame + ADS_FRAME_BYTES - sizeof(info), sizeof(info));
        receive(reinterpret_cast<const char *>(header + 1), size, info, sequence);
      }
      __atomic_store_n(&header->flagReady, 0, __ATOMIC_RELEASE);
    }
  }

private:
  char *memory;
  const AdsRingControl *control;
  const __u64 capacity;
  __u64 consumed = 0;
};

#endif

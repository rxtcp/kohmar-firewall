#ifndef ADS_PACKET_RING_H
#define ADS_PACKET_RING_H

#include "../KernelAbi/ads_abi.h"

#include <cstddef>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <optional>
#ifndef Q_MOC_RUN
#include <span>
#endif
#include <sys/stat.h>
#include <unistd.h>

struct NewPacketHeader {
  int flagReady;
  int size;
};

static_assert(sizeof(NewPacketHeader) == ADS_FRAME_HEADER_BYTES);
static_assert(alignof(NewPacketHeader) == 4);
static_assert(offsetof(NewPacketHeader, flagReady) == 0);
static_assert(offsetof(NewPacketHeader, size) == 4);
static_assert(sizeof(NewPacketHeader) + ADS_CAPTURE_BYTES <= ADS_FRAME_SEQUENCE_OFFSET,
              "Ring payload overlaps the trailer");

class PacketRingReader {
public:
  struct Publication {
    __u64 sequence = 0;
    __u64 dropped = 0;
  };

  // The mapped storage must remain valid and aligned for the ring headers.
  explicit PacketRingReader(std::span<char> memory)
      : memory(memory), control(reinterpret_cast<const AdsRingControl *>(memory.data())),
        capacity(memory.size() >= 2 * ADS_FRAME_BYTES && memory.size() % ADS_FRAME_BYTES == 0
                     ? memory.size() / ADS_FRAME_BYTES - 1
                     : 0) {}

  bool compatible() const {
    return capacity != 0 && __atomic_load_n(&control->version, __ATOMIC_ACQUIRE) == ADS_RING_VERSION;
  }

  static size_t mappingSize(int descriptor, bool *live = nullptr) {
    struct stat status{};
    if (fstat(descriptor, &status) < 0)
      return 0;
    if (live)
      *live = S_ISCHR(status.st_mode);
    if (S_ISREG(status.st_mode) && status.st_size >= ADS_FRAME_BYTES * 2 &&
        status.st_size <= ADS_MAX_RING_BYTES && status.st_size % ADS_FRAME_BYTES == 0)
      return static_cast<std::size_t>(status.st_size); // Recorded rings use the file length.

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

  std::optional<Publication> publication() const {
    if (!capacity)
      return std::nullopt;
    // A writer can be interrupted between the two changes of publication.
    // Let the caller poll again and honor its stop request in the meantime.
    for (int attempt = 0; attempt < 32; ++attempt) {
      const auto version = __atomic_load_n(&control->publication, __ATOMIC_ACQUIRE);
      if (version & 1)
        continue;
      const Publication observed{readCounter(control->sequence), readCounter(control->dropped)};
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      if (version == __atomic_load_n(&control->publication, __ATOMIC_RELAXED))
        return observed;
    }
    return std::nullopt;
  }

  void skipPublished(Publication observed) { consumed = observed.sequence; }
  __u64 consumedSequence() const { return consumed; }

  template <typename Receive>
  __u64 readAvailable(const std::atomic<bool> &stopping, Receive receive) {
    const auto observed = publication();
    return observed ? readAvailable(*observed, stopping, receive) : 0;
  }

  template <typename Receive>
  __u64 readAvailable(Publication observed, const std::atomic<bool> &stopping, Receive receive) {
    const auto published = observed.sequence;
    if (!capacity || published < consumed)
      return 0;
    __u64 skipped = 0;
    if (published - consumed > capacity) {
      skipped = published - consumed - capacity;
      consumed = published - capacity;
    }

    while (consumed < published && !stopping) {
      const auto sequence = ++consumed;
      auto *frame = memory.data() + (1 + (sequence - 1) % capacity) * ADS_FRAME_BYTES;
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
        receive(std::span<const char>(frame + ADS_FRAME_HEADER_BYTES, static_cast<std::size_t>(size)), info,
                sequence);
      } else {
        ++skipped;
      }
      __atomic_store_n(&header->flagReady, 0, __ATOMIC_RELEASE);
    }
    return skipped;
  }

private:
  static __u64 readCounter(const AdsRingCounter &counter) {
    const auto low = __atomic_load_n(&counter.low, __ATOMIC_RELAXED);
    const auto high = __atomic_load_n(&counter.high, __ATOMIC_RELAXED);
    return (__u64(high) << 32) | low;
  }

  std::span<char> memory;
  const AdsRingControl *control;
  const __u64 capacity;
  __u64 consumed = 0;
};

#endif

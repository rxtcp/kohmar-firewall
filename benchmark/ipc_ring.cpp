#include "ipc_ring.h"

#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <new>
#include <semaphore.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace {
constexpr uint64_t magic = 0x4b4f484d41525231;
constexpr uint32_t abi = 1;
constexpr uint32_t slots = 8;
constexpr uint32_t bodyLimit = 1024 * 1024;
constexpr uint32_t cacheLine = 64;

// libc semaphores stay in this module. Java accesses the same bytes through the C ABI.
struct alignas(cacheLine) QueueState {
  sem_t freeSlots{};
  sem_t readySlots{};
  std::atomic<uint32_t> depth{};
  std::atomic<uint32_t> peak{};
};

struct alignas(cacheLine) Slot {
  uint64_t publication{};
  uint32_t length{};
  uint32_t generation{};
  std::array<std::byte, bodyLimit> data{};
};

struct alignas(cacheLine) Header {
  uint64_t marker{};
  uint32_t layout{};
  uint32_t generation{};
  uint32_t headerBytes{};
  uint32_t slotBytes{};
  uint32_t queueSlots{};
  uint32_t totalBytes{};
};

struct Region {
  Header header;
  std::array<QueueState, 2> states;
  std::array<std::array<Slot, slots>, 2> queues;
};

static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(sem_t) == 32 && alignof(sem_t) == 8);
static_assert(std::atomic<uint32_t>::is_always_lock_free);
static_assert(sizeof(Header) == 64 && sizeof(QueueState) == 128 && sizeof(Slot) == 1048640);
static_assert(offsetof(Region, queues) == 320 && sizeof(Region) == 16778560);

struct Descriptor {
  int fd{-1};
  ~Descriptor() {
    if (fd >= 0)
      ::close(fd);
  }
};

struct Unmap {
  void operator()(Region *region) const noexcept { ::munmap(region, sizeof(Region)); }
};

using Mapping = std::unique_ptr<Region, Unmap>;

Mapping map(int fd) {
  auto *region = ::mmap(nullptr, sizeof(Region), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  return Mapping(region == MAP_FAILED ? nullptr : static_cast<Region *>(region));
}

bool safeFile(int fd, struct stat &entry) {
  return ::fstat(fd, &entry) == 0 && S_ISREG(entry.st_mode) && entry.st_uid == ::geteuid() &&
         entry.st_gid == ::getegid() && (entry.st_mode & 0777) == 0600 && entry.st_size == sizeof(Region);
}

bool current(const Region &region, uint32_t generation) {
  const auto &header = region.header;
  return generation != 0 && header.marker == magic && header.layout == abi &&
         header.generation == generation && header.headerBytes == sizeof(Header) &&
         header.slotBytes == sizeof(Slot) && header.queueSlots == slots &&
         header.totalBytes == sizeof(Region);
}

int waitFor(sem_t &semaphore, uint32_t timeout) {
  timespec end{};
  if (::clock_gettime(CLOCK_MONOTONIC, &end) != 0)
    return KOHMAR_RING_SYSTEM;
  end.tv_sec += timeout / 1000;
  end.tv_nsec += long(timeout % 1000) * 1000000;
  if (end.tv_nsec >= 1000000000) {
    ++end.tv_sec;
    end.tv_nsec -= 1000000000;
  }
  while (::sem_clockwait(&semaphore, CLOCK_MONOTONIC, &end) != 0) {
    if (errno == ETIMEDOUT)
      return KOHMAR_RING_TIMEOUT;
    if (errno != EINTR)
      return KOHMAR_RING_SYSTEM;
  }
  return KOHMAR_RING_OK;
}

bool removeOwned(const char *path, int fd) {
  struct stat named {
  }, openFile{};
  return ::lstat(path, &named) == 0 && ::fstat(fd, &openFile) == 0 && named.st_ino == openFile.st_ino &&
         named.st_dev == openFile.st_dev && ::unlink(path) == 0;
}
} // namespace

struct kohmar_ring {
  Mapping region;
  uint32_t role{};
  uint64_t sent{};
  uint64_t read{};
};

uint32_t kohmar_ring_abi() noexcept { return abi; }

int32_t kohmar_ring_create(const char *path, uint32_t generation) noexcept {
  if (!path || !generation)
    return KOHMAR_RING_INVALID;
  Descriptor file{::open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600)};
  if (file.fd < 0)
    return KOHMAR_RING_SYSTEM;
  auto mapping = ::ftruncate(file.fd, sizeof(Region)) == 0 ? map(file.fd) : Mapping{};
  if (!mapping) {
    removeOwned(path, file.fd);
    return KOHMAR_RING_SYSTEM;
  }
  auto &region = *std::construct_at(mapping.get());
  unsigned initialized = 0;
  for (auto &queue : region.states) {
    if (::sem_init(&queue.freeSlots, 1, slots) != 0)
      break;
    if (::sem_init(&queue.readySlots, 1, 0) != 0) {
      ::sem_destroy(&queue.freeSlots);
      break;
    }
    ++initialized;
  }
  if (initialized != region.states.size()) {
    for (unsigned i = 0; i < initialized; ++i) {
      ::sem_destroy(&region.states[i].readySlots);
      ::sem_destroy(&region.states[i].freeSlots);
    }
    removeOwned(path, file.fd);
    return KOHMAR_RING_SYSTEM;
  }
  region.header = {magic, abi, generation, sizeof(Header), sizeof(Slot), slots, sizeof(Region)};
  return KOHMAR_RING_OK;
}

int32_t kohmar_ring_open(const char *path, uint32_t generation, uint32_t role,
                         kohmar_ring **handle) noexcept {
  if (!handle)
    return KOHMAR_RING_INVALID;
  *handle = nullptr;
  if (!path || !generation || role > KOHMAR_RING_JAVA)
    return KOHMAR_RING_INVALID;
  Descriptor file{::open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
  struct stat entry {};
  if (file.fd < 0 || !safeFile(file.fd, entry))
    return KOHMAR_RING_INVALID;
  auto mapping = map(file.fd);
  if (!mapping)
    return KOHMAR_RING_SYSTEM;
  if (!current(*mapping, generation))
    return KOHMAR_RING_STALE;
  *handle = new (std::nothrow) kohmar_ring{std::move(mapping), role, 0, 0};
  return *handle ? KOHMAR_RING_OK : KOHMAR_RING_SYSTEM;
}

void kohmar_ring_close(kohmar_ring *handle) noexcept { delete handle; }

int32_t kohmar_ring_destroy(const char *path, uint32_t generation) noexcept {
  if (!path || !generation)
    return KOHMAR_RING_INVALID;
  Descriptor file{::open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
  struct stat entry {};
  if (file.fd < 0 || !safeFile(file.fd, entry))
    return KOHMAR_RING_INVALID;
  auto mapping = map(file.fd);
  if (!mapping)
    return KOHMAR_RING_SYSTEM;
  if (!current(*mapping, generation))
    return KOHMAR_RING_STALE;
  for (auto &queue : mapping->states) {
    if (::sem_destroy(&queue.readySlots) != 0 || ::sem_destroy(&queue.freeSlots) != 0)
      return KOHMAR_RING_SYSTEM;
  }
  mapping->header.marker = 0;
  return removeOwned(path, file.fd) ? KOHMAR_RING_OK : KOHMAR_RING_SYSTEM;
}

int32_t kohmar_ring_send(kohmar_ring *handle, const void *input, uint32_t length, uint32_t timeout,
                         uint64_t *publication) noexcept {
  if (!handle || !input || !publication || !length || length > bodyLimit || timeout > 5000)
    return KOHMAR_RING_INVALID;
  auto &queue = handle->region->states[handle->role];
  const int status = waitFor(queue.freeSlots, timeout);
  if (status != KOHMAR_RING_OK)
    return status;
  auto &slot = handle->region->queues[handle->role][handle->sent % slots];
  slot.length = length;
  slot.generation = handle->region->header.generation;
  slot.publication = handle->sent + 1;
  std::memcpy(slot.data.data(), input, length);
  const auto depth = 1 + queue.depth.fetch_add(1, std::memory_order_relaxed);
  // One producer owns peak. Depth excludes a consumer that has released the slot.
  if (depth > queue.peak.load(std::memory_order_relaxed))
    queue.peak.store(depth, std::memory_order_relaxed);
  if (::sem_post(&queue.readySlots) != 0)
    return KOHMAR_RING_SYSTEM;
  *publication = ++handle->sent;
  return KOHMAR_RING_OK;
}

int32_t kohmar_ring_receive(kohmar_ring *handle, void *output, uint32_t capacity, uint32_t timeout,
                            uint32_t *length, uint64_t *publication) noexcept {
  if (!handle || !output || !capacity || !length || !publication || timeout > 5000)
    return KOHMAR_RING_INVALID;
  const auto incoming = 1 - handle->role;
  auto &queue = handle->region->states[incoming];
  const int status = waitFor(queue.readySlots, timeout);
  if (status != KOHMAR_RING_OK)
    return status;
  const auto &slot = handle->region->queues[incoming][handle->read % slots];
  if (!slot.length || slot.length > bodyLimit || slot.length > capacity ||
      slot.publication != handle->read + 1 || slot.generation != handle->region->header.generation) {
    // This generation cannot be reused after a reader encounters an invalid publication.
    return KOHMAR_RING_STALE;
  }
  *length = slot.length;
  std::memcpy(output, slot.data.data(), slot.length);
  queue.depth.fetch_sub(1, std::memory_order_relaxed);
  if (::sem_post(&queue.freeSlots) != 0)
    return KOHMAR_RING_SYSTEM;
  *publication = ++handle->read;
  return KOHMAR_RING_OK;
}

uint32_t kohmar_ring_peak(const kohmar_ring *handle) noexcept {
  return handle ? handle->region->states[handle->role].peak.load(std::memory_order_relaxed) : 0;
}

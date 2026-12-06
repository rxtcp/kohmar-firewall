#ifndef TESTS_RUNTIME_CLIENT_FIXTURE_H
#define TESTS_RUNTIME_CLIENT_FIXTURE_H

#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "receiver_ring_files.h"

namespace runtime_client_fixture {
inline constexpr double firstTcpScore = 7.5932750813616812;
inline constexpr double secondTcpScore = 3.8309464179295505;

inline const policy::CreateRule manualRule{
    {policy::Direction::Input, 0xcb007109u, {}, {}, 443, policy::Protocol::Tcp, policy::Verdict::Accept},
    "-",
    "-"};

bool writeInputs();
std::unique_ptr<PacketReceiver> createCapture();

class CaptureDevice {
  public:
    CaptureDevice();
    ~CaptureDevice();
    CaptureDevice(const CaptureDevice &) = delete;
    CaptureDevice &operator=(const CaptureDevice &) = delete;
};
} // namespace runtime_client_fixture

#endif

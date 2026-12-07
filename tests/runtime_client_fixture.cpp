#include "runtime_client_fixture.h"
#include "Capture/packet_receiver.h"

#include <atomic>
#include <cstdarg>
#include <fcntl.h>

namespace {
std::atomic_bool useFile = false;
}

bool runtime_client_fixture::writeInputs() {
    auto settings = receiverSettings;
    settings.replace("tcp_anomaly_limit=40", "tcp_anomaly_limit=6");
    settings.replace("tcp_generate_rules=false", "tcp_generate_rules=true");
    return writeReceiverFiles(settings) &&
           writeFile("readerd.conf", "max_buffer_memory=8192\nsniffer_memory_map_size=8192\n"
                                     "buffer_delay=5\nlogging=off\n") &&
           receiver_fixture::writeRing(false, 1);
}

std::unique_ptr<PacketReceiver> runtime_client_fixture::createCapture() {
    auto capture = std::make_unique<PacketReceiver>();
    capture->setFlowWindowPacketLimit(2);
    return capture;
}

runtime_client_fixture::CaptureDevice::CaptureDevice() { useFile = true; }
runtime_client_fixture::CaptureDevice::~CaptureDevice() { useFile = false; }

extern "C" int __real_open(const char *, int, ...);

extern "C" int __wrap_open(const char *path, int flags, ...) {
    if (useFile && std::strcmp(path, receiver_fixture::ringDevice) == 0)
        return __real_open(receiver_fixture::ringFile, flags);
    if (!(flags & O_CREAT))
        return __real_open(path, flags);
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, mode_t);
    va_end(arguments);
    return __real_open(path, flags, mode);
}

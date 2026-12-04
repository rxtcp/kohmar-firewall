#ifndef KOHMAR_LEGACY_READER_H
#define KOHMAR_LEGACY_READER_H

#include "utils/Thread.h"

#include <atomic>
#include <cstddef>
#include <pthread.h>
#include <queue>
#include <semaphore.h>
#include <string>
#include <vector>

class Logger;

using PacketBatch = std::vector<std::vector<char>>;
extern std::atomic<int> bufferLength, delay;
extern std::atomic<bool> flagStopOutput, flagStopKernelReader;
extern std::atomic<std::size_t> droppedLegacyPackets;
extern std::queue<PacketBatch> outputQueue;
extern std::size_t outputBytes;
extern std::string pathToConfig;
extern Logger *logger;
extern pthread_cond_t captureWait;

struct OutputWakeup {
    sem_t ready;
    OutputWakeup();
    ~OutputWakeup();
};
extern OutputWakeup outputWakeup;

class OutputThread : public Thread {
public:
    void run() override;
};

class KernelDataReaderThread : public Thread {
public:
    bool prepare();
    void run() override;
    ~KernelDataReaderThread() override;

private:
    char *mapping = nullptr;
    std::size_t size = 0;
    bool live = false;
};

const char *protocol_from_number(int n);
int ReaderDaemonStopWork();
int ReaderDaemonWork();
int ReaderDaemonRereadConfig();
int reader(int argc, char **argv);

#endif

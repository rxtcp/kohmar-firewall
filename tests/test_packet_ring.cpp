#include "Capture/packet_ring.h"
#include "wire_layout.h"

#include <QtTest>
#include <array>
#include <atomic>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

class PacketRingTest : public QObject {
    Q_OBJECT

  private slots:
    void kernelRingMetadataDeterminesTheMappingSize_data() {
        QTest::addColumn<unsigned>("version");
        QTest::addColumn<unsigned>("bytes");
        QTest::addColumn<int>("replyLength");
        QTest::addColumn<size_t>("expected");
        QTest::newRow("4-kib-pages") << unsigned(ADS_RING_VERSION) << 8192u << 8 << size_t(8192);
        QTest::newRow("64-kib-pages") << unsigned(ADS_RING_VERSION) << 65536u << 8 << size_t(65536);
        QTest::newRow("old-layout") << unsigned(ADS_RING_VERSION - 1) << 8192u << 8 << size_t(0);
        QTest::newRow("truncated-reply") << unsigned(ADS_RING_VERSION) << 8192u << 4 << size_t(0);
        QTest::newRow("missing-data-slot") << unsigned(ADS_RING_VERSION) << 2048u << 8 << size_t(0);
        QTest::newRow("unaligned-size") << unsigned(ADS_RING_VERSION) << 8193u << 8 << size_t(0);
        QTest::newRow("over-maximum") << unsigned(ADS_RING_VERSION) << 0x80000000u << 8 << size_t(0);
    }

    void kernelRingMetadataDeterminesTheMappingSize() {
        QFETCH(unsigned, version);
        QFETCH(unsigned, bytes);
        QFETCH(int, replyLength);
        QFETCH(size_t, expected);
        QTemporaryFile layout;
        QVERIFY(layout.open());
        const AdsRingInfo info{version, bytes};
        QCOMPARE(layout.write(reinterpret_cast<const char *>(&info), replyLength), qint64(replyLength));
        QVERIFY(layout.flush());
        QVERIFY(layout.seek(0));
        const auto length = PacketRingReader::mappingSize(layout.handle());
        const auto error = errno;
        QCOMPARE(length, expected);
        if (!expected)
            QCOMPARE(error, EPROTO);
    }

    void ringLayoutReadRequiresAnOpenDevice() {
        QCOMPARE(PacketRingReader::mappingSize(-1), size_t(0));
        QCOMPARE(errno, EBADF);
    }

    void ringCountersPreserveTheHighWordAndReportSkippedSlots() {
        alignas(AdsRingControl) char memory[2 * ADS_FRAME_BYTES]{};
        const AdsRingControl control{1, ADS_RING_VERSION, {4, 1}, {2, 1}, 0};
        std::memcpy(memory, &control, sizeof(control));
        auto *frame = memory + ADS_FRAME_BYTES;
        const NewPacketHeader header{1, 1};
        std::memcpy(frame, &header, sizeof(header));
        frame[sizeof(header)] = 'A';
        const __u64 publication = (1ULL << 32) + 4;
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &publication, sizeof(publication));
        PacketRingReader reader(memory);
        QVERIFY(reader.compatible());
        const auto observed = reader.publication();
        QVERIFY(observed);
        QCOMPARE(observed->sequence, publication);
        QCOMPARE(observed->dropped, (1ULL << 32) + 2);

        std::atomic<bool> stop{false};
        QList<__u64> delivered;
        QByteArray payload;
        const auto receive = [&](std::span<const char> bytes, AdsCaptureInfo, __u64 sequence) {
            delivered.append(sequence);
            payload.append(bytes.data(), static_cast<int>(bytes.size()));
        };
        QCOMPARE(reader.readAvailable(stop, receive), publication - 1);
        QCOMPARE(delivered, QList<__u64>{publication});
        QCOMPARE(payload, QByteArray("A"));
        QCOMPARE(reader.readAvailable(stop, receive), 0ULL);

        auto next = control;
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        QCOMPARE(reader.readAvailable(stop, receive), 1ULL);
        QCOMPARE(delivered.size(), 1);

        // A producer can reuse a slot after the reader has loaded the cursor.
        // The observed slot belongs to the following publication in that case.
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        const auto reused = publication + 3;
        std::memcpy(frame, &header, sizeof(header));
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &reused, sizeof(reused));
        frame[sizeof(header)] = 'B';
        QCOMPARE(reader.readAvailable(stop, receive), 1ULL);
        QCOMPARE(delivered.size(), 1);
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        stop = true;
        QCOMPARE(reader.readAvailable(stop, receive), 0ULL);
        QCOMPARE(delivered.size(), 1);
        stop = false;
        QCOMPARE(reader.readAvailable(stop, receive), 0ULL);
        QCOMPARE(delivered, (QList<__u64>{publication, reused}));
        QCOMPARE(payload, QByteArray("AB"));
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        const auto emptySequence = reused + 1;
        const NewPacketHeader empty{1, 0};
        std::memcpy(frame, &empty, sizeof(empty));
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &emptySequence, sizeof(emptySequence));
        QCOMPARE(reader.readAvailable(stop, receive), 1ULL);
        QCOMPARE(payload, QByteArray("AB"));
    }

    void unreadablePublicationDoesNotAdvanceTheReaderOrPreventStopping() {
        alignas(AdsRingControl) char memory[2 * ADS_FRAME_BYTES]{};
        auto *control = reinterpret_cast<AdsRingControl *>(memory);
        control->version = ADS_RING_VERSION;
        control->sequence = {1, 0};
        control->publication = 1; // A producer has started to publish this frame.
        const NewPacketHeader header{1, 1};
        auto *frame = memory + ADS_FRAME_BYTES;
        std::memcpy(frame, &header, sizeof(header));
        frame[sizeof(header)] = 'A';
        const __u64 sequence = 1;
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &sequence, sizeof(sequence));

        PacketRingReader reader(memory);
        std::atomic<bool> stopping{false};
        QByteArray payload;
        const auto receive = [&](std::span<const char> data, AdsCaptureInfo, __u64) {
            payload.append(data.data(), static_cast<int>(data.size()));
        };
        QVERIFY(!reader.publication());
        QCOMPARE(reader.readAvailable(stopping, receive), 0ULL);
        QVERIFY(payload.isEmpty());
        stopping = true;
        QCOMPARE(reader.readAvailable(stopping, receive), 0ULL);
        control->publication = 2;
        stopping = false;
        QCOMPARE(reader.readAvailable(stopping, receive), 0ULL);
        QCOMPARE(payload, QByteArray("A"));
    }

    void slotsAcceptOnlyCommittedFramesWithinThePayloadCapacity_data() {
        QTest::addColumn<int>("state");
        QTest::addColumn<int>("size");
        QTest::addColumn<int>("available");
        QTest::newRow("reserved") << 2 << 1 << 0;
        QTest::newRow("oversize") << 1 << int(ADS_CAPTURE_BYTES + 1) << 0;
        QTest::newRow("capacity") << 1 << int(ADS_CAPTURE_BYTES) << int(ADS_CAPTURE_BYTES);
    }

    void slotsAcceptOnlyCommittedFramesWithinThePayloadCapacity() {
        QFETCH(int, state);
        QFETCH(int, size);
        QFETCH(int, available);
        alignas(AdsRingControl) char memory[2 * ADS_FRAME_BYTES]{};
        const AdsRingControl control{1, ADS_RING_VERSION, {1, 0}, {}, 0};
        std::memcpy(memory, &control, sizeof(control));
        auto *frame = memory + ADS_FRAME_BYTES;
        const NewPacketHeader header{state, size};
        std::memcpy(frame, &header, sizeof(header));
        const __u64 sequence = 1;
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &sequence, sizeof(sequence));
        PacketRingReader reader(memory);
        std::atomic<bool> stopping{false};
        int delivered = 0;
        const auto skipped =
            reader.readAvailable(stopping, [&](std::span<const char> bytes, AdsCaptureInfo, __u64) {
                delivered += static_cast<int>(bytes.size());
            });
        QCOMPARE(delivered, available);
        QCOMPARE(skipped, __u64(available == 0));
    }
};

QTEST_GUILESS_MAIN(PacketRingTest)
#include "test_packet_ring.moc"

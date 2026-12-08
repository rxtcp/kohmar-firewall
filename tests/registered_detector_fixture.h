#ifndef TESTS_REGISTERED_DETECTOR_FIXTURE_H
#define TESTS_REGISTERED_DETECTOR_FIXTURE_H

#include "Detection/domain/detection_input.h"

#include <QFile>
#include <QtEndian>

inline constexpr DetectorId fixtureDetector{42};

inline DetectorScorers::Additional testDetector(bool correction) {
    DetectorScorers::Additional registration{
        fixtureDetector, DetectorScorers::ExtensionTcp{[correction](const TcpSequence &input) {
            DetectorOutput result{double(input.history.size())};
            if (correction) {
                result.target = detection::ReactionTarget{detection::ReactionDirection::Input,
                                                          qToBigEndian(0xc0000201u),
                                                          qToBigEndian(0xc6336402u),
                                                          {},
                                                          80,
                                                          detection::ReactionProtocol::Tcp};
                result.feedback = QByteArray(input.history.data(), int(input.history.size()));
            }
            return result;
        }},
        DetectorPolicy{2., true}};
    if (correction) {
        registration.writeFeedback = [](const QByteArray &data) -> std::optional<QString> {
            QFile file("extension.feedback");
            if (!file.open(QIODevice::WriteOnly | QIODevice::Append) ||
                file.write(data + '\n') != data.size() + 1)
                return file.errorString();
            return {};
        };
    }
    return registration;
}

#endif

#ifndef ADS_OFFLINE_PROFILE_H
#define ADS_OFFLINE_PROFILE_H

#include <QString>
#include <expected>

namespace capture {
std::expected<void, QString> writeOfflineProfile(const QString &features, const QString &templateDirectory,
                                                 const QString &outputDirectory);
}
#endif

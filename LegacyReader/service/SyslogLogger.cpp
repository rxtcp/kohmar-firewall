#include <syslog.h>
#include <mutex>

#include "SyslogLogger.h"

namespace {
std::mutex syslogMutex;
}

SyslogLogger::SyslogLogger() = default;

/* set log name and open it */
void SyslogLogger::setName(std::string name) {
  std::lock_guard<std::mutex> lock(syslogMutex);
  Logger::setName(std::move(name));
}

/* relization of log string to syslog */
void SyslogLogger::log(std::string logMessage) {
  std::lock_guard<std::mutex> lock(syslogMutex);
  openlog(name.empty() ? nullptr : name.c_str(), LOG_CONS, LOG_DAEMON);
  syslog(LOG_INFO, "%s", logMessage.c_str());
  closelog();
}

SyslogLogger::~SyslogLogger() = default;

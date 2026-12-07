#ifndef SYSLOGLOGGER_H_
#define SYSLOGLOGGER_H_

#include "../../Platform/logging/Logger.h"

/*
 * Realization of logging using syslog
 */
class SyslogLogger : public Logger {
public:
  SyslogLogger();
  void log(std::string logMessage) override;
  void setName(std::string name) override;
  virtual ~SyslogLogger();
};

#endif /* SYSLOGLOGGER_H_ */

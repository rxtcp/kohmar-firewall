TEMPLATE = app
TARGET = ads_drvctl
CONFIG -= qt
QMAKE_CXXFLAGS += -std=c++17

SOURCES += ads_drvctl.cpp \
    module_settings.cpp \
    system_operations.cpp \
    ../Platform/logging/PrintfLogger.cpp \
    ../Platform/logging/Logger.cpp \
    ../Platform/config/ConfigReader.cpp
HEADERS += module_settings.h system_operations.h \
    ../Platform/logging/PrintfLogger.h \
    ../Platform/logging/Logger.h \
    ../Platform/config/ConfigReader.h

#libs include

LIBS += -lpthread

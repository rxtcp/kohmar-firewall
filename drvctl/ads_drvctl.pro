TEMPLATE = app
TARGET = ads_drvctl
CONFIG -= qt
QMAKE_CXXFLAGS += -std=c++17

SOURCES += ads_drvctl.cpp \
    module_settings.cpp \
    system_operations.cpp \
    ../Common/utils/PrintfLogger.cpp \
    ../Common/utils/Logger.cpp \
    ../Common/utils/ConfigReader.cpp
HEADERS += module_settings.h system_operations.h \
    ../Common/utils/PrintfLogger.h \
    ../Common/utils/Logger.h \
    ../Common/utils/ConfigReader.h

INCLUDEPATH += ../Common/utils

#libs include

LIBS += -lpthread

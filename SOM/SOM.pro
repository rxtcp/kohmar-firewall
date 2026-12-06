#-------------------------------------------------
#
# Project created by QtCreator 2013-05-02T15:45:14
#
#-------------------------------------------------

QT       += core gui

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

TARGET = SOM
TEMPLATE = app


SOURCES += main.cpp\
        mainwindow.cpp \
    som_demo_session.cpp \
    som_cell.cpp \
    som_sample_file.cpp \
    som_training_sample.cpp \
    selforganizedmap.cpp \
    training_parameters.cpp

HEADERS  += mainwindow.h \
    som_demo_session.h \
    som_cell.h \
    som_sample_file.h \
    som_training_sample.h \
    selforganizedmap.h \
    ../Detection/domain/som_training_parameters.h \
    training_parameters.h

QMAKE_CXXFLAGS = -g
QMAKE_CXXFLAGS += -std=c++23
QMAKE_CFLAGS = -g
QMAKE_LFLAGS = -g

FORMS    += mainwindow.ui

OTHER_FILES += \
    toRecognize.dat \
    flow.samples

som_data.files = $$PWD/flow.samples $$PWD/toRecognize.dat
som_data.path = $$OUT_PWD
COPIES += som_data

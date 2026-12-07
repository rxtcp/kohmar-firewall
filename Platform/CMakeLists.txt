add_library(ads_platform STATIC
    config/ConfigReader.cpp
    config/ConfigReader.h
    logging/Logger.cpp
    logging/Logger.h
    logging/PrintfLogger.cpp
    logging/PrintfLogger.h
    qt/StdThread.cpp
    qt/StdThread.h
    qt/background_task.h
)
target_compile_features(ads_platform PUBLIC cxx_std_17)
target_link_libraries(ads_platform PUBLIC Qt${QT_VERSION_MAJOR}::Core Threads::Threads)
set_target_properties(ads_platform PROPERTIES AUTOUIC OFF)

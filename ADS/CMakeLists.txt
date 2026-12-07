cmake_minimum_required(VERSION 3.20)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(ADS VERSION 1.0 LANGUAGES CXX)
    include(../cmake/KohmarBuild.cmake)
else()
    include(cmake/ClientTargets.cmake)
endif()

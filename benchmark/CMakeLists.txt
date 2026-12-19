add_library(benchmark_contract STATIC contract.cpp inputs.cpp)
target_link_libraries(benchmark_contract PUBLIC Qt6::Core)

if(KOHMAR_BUILD_BENCHMARK)
    add_executable(benchmark_agent agent.cpp)
    set_target_properties(benchmark_agent PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    target_link_libraries(benchmark_agent PRIVATE Qt6::Core Qt6::Network)
endif()

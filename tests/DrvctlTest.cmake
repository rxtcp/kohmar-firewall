find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)

add_drvctl_program(drvctl_test_process "${CMAKE_CURRENT_LIST_DIR}/drvctl_fixture.cpp")
target_compile_definitions(drvctl_test_process PRIVATE
    ADS_PROC_DEVICES_PATH="proc-devices.fixture" ADS_DRVCTL_LOCK_PATH="drvctl.fixture.lock"
    ADS_DRVCTL_TIMEOUT_MS=40)
target_link_options(drvctl_test_process PRIVATE
    -Wl,--wrap=posix_spawnp,--wrap=posix_spawn,--wrap=waitpid,--wrap=kill,--wrap=open,--wrap=mknod,--wrap=lstat,--wrap=chmod,--wrap=write,--wrap=unlink,--wrap=close,--wrap=access)
add_test(NAME test_drvctl
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_LIST_DIR}/test_drvctl.py"
            $<TARGET_FILE:drvctl_test_process>)
set_tests_properties(test_drvctl PROPERTIES TIMEOUT 20)

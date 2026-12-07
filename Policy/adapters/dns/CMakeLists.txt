add_library(dns_resolution STATIC
    dns_resolver.cpp dns_resolver.h
    policy_name_resolver.cpp policy_name_resolver.h
)
target_compile_features(dns_resolution PUBLIC cxx_std_17)
target_link_libraries(dns_resolution PUBLIC Qt${QT_VERSION_MAJOR}::Network
    PRIVATE policy_application Threads::Threads)
set_target_properties(dns_resolution PROPERTIES AUTOMOC OFF AUTOUIC OFF)

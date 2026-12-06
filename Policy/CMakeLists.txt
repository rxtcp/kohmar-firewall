add_library(policy_domain STATIC
    domain/automatic_rule_set.cpp domain/automatic_rule_set.h
    domain/saved_policy.cpp domain/saved_policy.h
    domain/dns_selector.cpp domain/dns_selector.h
    domain/rule_commands.h
)
set_target_properties(policy_domain PROPERTIES AUTOMOC OFF AUTOUIC OFF)
target_compile_features(policy_domain PUBLIC cxx_std_17)
target_link_libraries(policy_domain PUBLIC Qt${QT_VERSION_MAJOR}::Core)

add_library(policy_application STATIC
    application/automatic_policy.h
    application/automatic_rules.cpp application/automatic_rules.h
    application/policy_operations.cpp application/policy_operations.h
    application/policy_ports.h
    ../Common/utils/background_task.h
)
target_link_libraries(policy_application PUBLIC policy_domain)
set_target_properties(policy_application PROPERTIES AUTOUIC OFF)

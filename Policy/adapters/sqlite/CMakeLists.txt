add_library(sqlite_policy STATIC
    dbmanager.cpp dbmanager.h
    sqlite_policy_schema.cpp sqlite_policy_schema.h
    sqlite_rule_row.cpp sqlite_rule_row.h
    sqlite_policy_store.cpp sqlite_policy_store.h
)
target_link_libraries(sqlite_policy PUBLIC policy_application PRIVATE ads_data_paths Qt${QT_VERSION_MAJOR}::Sql Qt${QT_VERSION_MAJOR}::Network)
set_target_properties(sqlite_policy PROPERTIES AUTOMOC OFF AUTOUIC OFF)

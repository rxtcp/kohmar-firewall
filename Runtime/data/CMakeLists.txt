add_library(ads_data_paths STATIC ads_paths.cpp ads_paths.h)
target_link_libraries(ads_data_paths PUBLIC Qt6::Core)
set_target_properties(ads_data_paths PROPERTIES AUTOMOC OFF AUTOUIC OFF)
target_compile_definitions(ads_data_paths PRIVATE ADS_INSTALLED_DATA="${ads_data_from_bin}")

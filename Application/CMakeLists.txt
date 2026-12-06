add_library(alert_reactions STATIC
    alert_correction.h
    alert_reactions.cpp alert_reactions.h
)
target_link_libraries(alert_reactions PUBLIC detection_application policy_application)
set_target_properties(alert_reactions PROPERTIES AUTOUIC OFF)

add_library(netlink_transport STATIC
    netlinkmanager.cpp netlinkmanager.h
    netlink_codec.cpp netlink_codec.h
    netlink_policy_kernel.cpp netlink_policy_kernel.h
)
target_link_libraries(netlink_transport PUBLIC policy_domain policy_application PRIVATE Threads::Threads)
set_target_properties(netlink_transport PROPERTIES AUTOMOC OFF AUTOUIC OFF)

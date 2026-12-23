add_library(packet_capture STATIC
    flow_samples.h ip_protocol_names.h
    packet_ring.h
    packet_receiver.cpp packet_receiver.h
    packet_receiver_impl.h packet_replay.h
    receiver_capture.cpp
    capture_transport.cpp capture_transport.h
    receiver_settings.cpp
    receiver_tcp_models.cpp
    receiver_tcp_sessions.cpp
    receiver_flow_model.cpp
    receiver_flow_window.cpp
)
target_link_libraries(packet_capture PUBLIC ads_platform detection_domain pst_model som_model
    PRIVATE ads_data_paths)
set_target_properties(packet_capture PROPERTIES AUTOUIC OFF)

if(KOHMAR_BUILD_EVAL)
    target_sources(packet_capture PRIVATE offline_profile.cpp offline_profile.h)
    add_library(packet_replay STATIC packet_replay.cpp pcap_source.cpp pcap_source.h)
    target_link_libraries(packet_replay PUBLIC packet_capture PRIVATE ads_data_paths)
    set_target_properties(packet_replay PROPERTIES AUTOMOC OFF AUTOUIC OFF)
endif()

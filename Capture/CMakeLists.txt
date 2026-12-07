add_library(packet_capture STATIC
    flow_samples.h ip_protocol_names.h
    packet_ring.h
    packet_receiver.cpp packet_receiver.h
    packet_receiver_impl.h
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
set_target_properties(packet_capture PROPERTIES CXX_EXTENSIONS ON AUTOUIC OFF)

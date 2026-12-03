idf_component_register(
    SRCS "src/ddp.cpp" "src/packets.cpp" "src/macro.cpp" "src/dns_codec.cpp"
    INCLUDE_DIRS "include"
)

target_compile_features(${COMPONENT_LIB} PUBLIC cxx_std_17)

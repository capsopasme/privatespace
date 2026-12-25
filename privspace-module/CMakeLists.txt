cmake_minimum_required(VERSION 3.22)
project(privspace LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

set(COMMON_CXX_FLAGS
    -O2
    -fvisibility=hidden
    -fvisibility-inlines-hidden
    -ffunction-sections
    -fdata-sections
    -fno-exceptions
    -fno-rtti
    -fno-threadsafe-statics
    -Wall
    -Wextra
)

set(COMMON_LINK_FLAGS
    -Wl,--gc-sections
    -Wl,-z,max-page-size=16384
    -Wl,-z,relro,-z,now
)

add_library(privspace SHARED
    native/src/module_main.cpp
    native/src/cloak_hook.cpp
)
target_include_directories(privspace PRIVATE native/include)
target_compile_options(privspace PRIVATE ${COMMON_CXX_FLAGS} -nostdlib++)
target_link_options(privspace PRIVATE ${COMMON_LINK_FLAGS} -nostdlib++ -Wl,--exclude-libs,ALL)
target_link_libraries(privspace PRIVATE log)

if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
    add_executable(privctl
        native/src/privctl.cpp
    )
    target_include_directories(privctl PRIVATE native/include)
    target_compile_options(privctl PRIVATE ${COMMON_CXX_FLAGS} -fPIE)
    target_link_options(privctl PRIVATE ${COMMON_LINK_FLAGS} -pie)
    target_link_libraries(privctl PRIVATE log)

    add_executable(privwatch
        native/src/privwatch.cpp
    )
    target_include_directories(privwatch PRIVATE native/include)
    target_compile_options(privwatch PRIVATE ${COMMON_CXX_FLAGS} -nostdlib++ -fPIE)
    target_link_options(privwatch PRIVATE ${COMMON_LINK_FLAGS} -nostdlib++ -pie)
    target_link_libraries(privwatch PRIVATE log)
endif()

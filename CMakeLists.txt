cmake_minimum_required(VERSION 3.25)

project(Detours
    VERSION 4.0.1
    DESCRIPTION "Microsoft Research Detours Package"
    LANGUAGES CXX
)

if(NOT WIN32)
    message(FATAL_ERROR "Detours supports Windows only.")
endif()

if(NOT MSVC)
    message(FATAL_ERROR "Detours CMake builds require MSVC or Clang-cl.")
endif()

set(DETOURS_COMPILER_ARCH "${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}")
if(DETOURS_COMPILER_ARCH STREQUAL "")
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(DETOURS_COMPILER_ARCH "x64")
    elseif(CMAKE_SIZEOF_VOID_P EQUAL 4)
        set(DETOURS_COMPILER_ARCH "X86")
    endif()
endif()

if(NOT DETOURS_COMPILER_ARCH MATCHES "^(X86|x64|X64|AMD64|i386|IA32)$")
    message(FATAL_ERROR
        "Detours CMake builds support x86 and x64. Detected architecture: '${DETOURS_COMPILER_ARCH}'.")
endif()

option(DETOURS_BUILD_TESTS "Build Detours unit tests" ${PROJECT_IS_TOP_LEVEL})
option(DETOURS_INSTALL "Generate Detours install rules" ${PROJECT_IS_TOP_LEVEL})

# This toolchain's named /std:c++23 and /std:c++26 switches are incomplete:
# MSVC 19.52 accepts c++23 and c++latest, while VS Clang-cl 22 accepts c++20
# and c++latest. /std:c++latest is the newest mode both compilers share.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_library(detours STATIC
    src/creatwth.cpp
    src/detours.cpp
    src/disasm.cpp
    src/disolarm.cpp
    src/disolarm64.cpp
    src/disolia64.cpp
    src/disolx64.cpp
    src/disolx86.cpp
    src/image.cpp
    src/modules.cpp
)
add_library(Detours::detours ALIAS detours)

target_include_directories(detours
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
        $<INSTALL_INTERFACE:include>
)

target_compile_definitions(detours
    PRIVATE
        WIN32_LEAN_AND_MEAN
        _WIN32_WINNT=0x0501
        $<$<CONFIG:Debug>:DETOUR_DEBUG=1>
        $<$<NOT:$<CONFIG:Debug>>:DETOUR_DEBUG=0>
)

target_compile_options(detours
    PRIVATE
        /std:c++latest
        /Zc:__cplusplus
        /W4
        /utf-8
        /Gy
        /EHa
        # clang-cl /O2 inlining miscompiles DetourFindRemotePayload into a stub.
        $<$<CXX_COMPILER_ID:Clang>:/Ob1>
)

set_target_properties(detours PROPERTIES
    OUTPUT_NAME detours
    CXX_EXTENSIONS OFF
)

if(DETOURS_BUILD_TESTS)
    enable_testing()

    add_executable(unittests
        tests/corruptor.cpp
        tests/main.cpp
        tests/payload.cpp
        tests/process_helpers.cpp
        tests/test_image_api.cpp
        tests/test_module_api.cpp
    )

    target_include_directories(unittests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )

    target_compile_definitions(unittests
        PRIVATE
            CATCH_CONFIG_NO_WINDOWS_SEH
            WIN32_LEAN_AND_MEAN
            $<$<CONFIG:Debug>:DETOUR_DEBUG=1>
            $<$<NOT:$<CONFIG:Debug>>:DETOUR_DEBUG=0>
    )

    target_compile_options(unittests
        PRIVATE
            /std:c++latest
            /Zc:__cplusplus
            /W4
            /utf-8
            /EHa
            /wd5311
    )

    target_link_libraries(unittests
        PRIVATE
            Detours::detours
            kernel32
            rpcrt4
    )

    add_test(NAME detours_unittests COMMAND unittests --reporter console --success --durations yes)
endif()

if(DETOURS_INSTALL)
    include(GNUInstallDirs)
    install(TARGETS detours
        EXPORT DetoursTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
    install(FILES
        src/detours.h
        src/detver.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    )
    install(EXPORT DetoursTargets
        FILE DetoursTargets.cmake
        NAMESPACE Detours::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Detours
    )
endif()

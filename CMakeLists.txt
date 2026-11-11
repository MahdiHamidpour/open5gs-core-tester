cmake_minimum_required(VERSION 3.16)
project(open5gs-core-tester VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(CORETESTER_BUILD_GUI "Build the Qt Widgets application" ON)
option(CORETESTER_BUILD_TESTS "Build the self tests" ON)

find_package(Qt6 REQUIRED COMPONENTS Core Network)

add_library(coretester_core STATIC
  src/core/Aper.cpp src/core/Crypto.cpp src/core/Transport.cpp src/core/GtpU.cpp
  src/proto/Ap.cpp src/proto/Ngap.cpp src/proto/S1ap.cpp src/proto/Nas5g.cpp src/proto/NasEps.cpp
  src/sim/Config.cpp src/sim/Sim5G.cpp src/sim/SimLte.cpp src/sim/Scenario.cpp src/sim/TestCatalog.cpp
  src/core/Transport.h src/core/GtpU.h src/sim/SimBase.h src/sim/Sim5G.h src/sim/SimLte.h src/sim/Scenario.h)
target_include_directories(coretester_core PUBLIC src)
target_link_libraries(coretester_core PUBLIC Qt6::Core Qt6::Network)
target_compile_options(coretester_core PRIVATE -Wall -Wextra)

add_executable(coretester-cli src/cli_main.cpp)
target_link_libraries(coretester-cli PRIVATE coretester_core)

if(CORETESTER_BUILD_GUI)
  find_package(Qt6 REQUIRED COMPONENTS Widgets)
  add_executable(coretester
    src/main.cpp
    src/ui/MainWindow.cpp src/ui/MainWindow.h
    src/ui/LadderView.cpp src/ui/LadderView.h
    src/ui/ConfigDialog.cpp src/ui/ConfigDialog.h
    src/ui/MessageBuilderDialog.cpp src/ui/MessageBuilderDialog.h
    src/ui/Catalog.cpp src/ui/Catalog.h
    resources/resources.qrc)
  target_link_libraries(coretester PRIVATE coretester_core Qt6::Widgets)
  install(TARGETS coretester RUNTIME DESTINATION bin)
endif()

if(CORETESTER_BUILD_TESTS)
  enable_testing()
  add_executable(test_crypto tests/test_crypto.cpp)
  target_link_libraries(test_crypto PRIVATE coretester_core)
  add_test(NAME crypto COMMAND test_crypto)
  add_executable(dump_ngap tests/dump_ngap.cpp)
  target_link_libraries(dump_ngap PRIVATE coretester_core)
  add_executable(dump_s1ap tests/dump_s1ap.cpp)
  target_link_libraries(dump_s1ap PRIVATE coretester_core)
endif()

install(TARGETS coretester-cli RUNTIME DESTINATION bin)

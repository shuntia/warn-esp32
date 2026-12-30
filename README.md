# WARN on ESP32

This repository contains the code and data I used to test [WARN](https://github.com/shuntia/warn) on actual ESP32 boards.

`libwarn_proto.a` is currently pinned to commit `d8ebb471` of <https://github.com/shuntia/warn>.

WARN is a compact binary format for emergency alerts. More information about the format itself and the CAP conversion benchmarks can be found in the main repository.

`warn_bench.c` is the program used to benchmark the encoding and decoding of a single WARN packet 1000 times, using a pseudo-random generator.
`warn_sender.c` and `warn_receiver.c` are the programs for senders and receivers for the RTT test, respectively. They use ESP-NOW for the communication process.

# Building

The library is currently pinned to commit d8ebb471 of the main WARN repository.

Be sure to change the target inside `CMakeLists.txt` to select what you are building.
The bundled library is targeted for Xtensa so it will only work on the original ESP32 or similar chips that use Xtensa.
Other than that, it should build properly for the ESP32 using the ESP-IDF toolchain, using `idf.py <command>` as per described in the toolchain.

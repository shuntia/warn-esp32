# WARN on ESP32

This repository contains the data used to test WARN on a real ESP32 with values obtained from it, as well as the WARN format library compiled for the ESP32 Xtensa architecture provided by Espressif.

`libwarn_proto` is currently pinned to commit `d8ebb471` of <https://github.com/shuntia/warn>.

Building requires the ESP-IDF C toolkit if using the pinned library, and additionally requires an Xtensa rustc build if building warn_proto from source.

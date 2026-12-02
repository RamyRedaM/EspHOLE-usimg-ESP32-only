# Host unit tests for the EspHOLE core logic (no ESP32 needed)
#   make -C tests                 run the tests
#   make -C tests LISTS="a b"     also build + check real blocklist files
CXX ?= g++
CXXFLAGS ?= -std=c++17 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer

host_tests: host_tests.cpp ../firmware/esphole_s3/core.cpp ../firmware/esphole_s3/core.h
	$(CXX) $(CXXFLAGS) -o $@ host_tests.cpp ../firmware/esphole_s3/core.cpp

run: host_tests
	./host_tests $(LISTS)

.DEFAULT_GOAL := run
.PHONY: run

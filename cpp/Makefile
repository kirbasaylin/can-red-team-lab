# Builds the SocketCAN sender. Linux-only (needs <linux/can.h>).
CXX ?= g++
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17

can_send: can_send.cpp
	$(CXX) $(CXXFLAGS) -o can_send can_send.cpp

clean:
	rm -f can_send

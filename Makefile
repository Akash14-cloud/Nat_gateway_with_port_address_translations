CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Werror -O2
BINS     := nat_gateway external_server internal_client

.PHONY: all test clean

all: $(BINS)

nat_gateway: nat_gateway.cpp pat_table.hpp
	$(CXX) $(CXXFLAGS) -o $@ $<

external_server: external_server.cpp pat_table.hpp
	$(CXX) $(CXXFLAGS) -o $@ $<

internal_client: internal_client.cpp pat_table.hpp
	$(CXX) $(CXXFLAGS) -o $@ $<

test: all
	./test.sh

clean:
	rm -rf $(BINS) test_logs

# This file builds ssh_logger

CXX      = g++
CXXFLAGS = -std=c++17 -Wall -O2

MYSQL = $(shell mysql_config --cflags --libs)
GTEST = -I/usr/include -Isrc -lgtest -lgtest_main -pthread

all: ssh_logger test_ssh_logger

ssh_logger: src/ssh_logger.cpp
	$(CXX) $(CXXFLAGS) -o $@ $^ $(MYSQL)

test: test_ssh_logger
	./test_ssh_logger

test_ssh_logger: tests/test_ssh_logger.cpp
	$(CXX) $(CXXFLAGS) -DUNIT_TESTING -o $@ $^ $(MYSQL) $(GTEST)

clean:
	rm -f ssh_logger test_ssh_logger
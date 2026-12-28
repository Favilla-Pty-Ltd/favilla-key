#!/bin/sh
set -e
cd "$(dirname "$0")"
g++ -std=c++17 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Wno-unused-function -o /tmp/se_space_test test.cpp
/tmp/se_space_test

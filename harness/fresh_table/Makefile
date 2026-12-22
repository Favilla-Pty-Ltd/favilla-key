# Host test for src/fresh_table.h (issue #87). make = UBSan run, then ASan run.
CXX  ?= g++
SRC   = ../../src
FLAGS = -std=c++17 -Wall -Wextra -I$(SRC)
.PHONY: all clean
all:
	@$(CXX) $(FLAGS) -fsanitize=undefined -fno-sanitize-recover=all -g -O1 -o t_ft_ub test_fresh_table.cpp && ./t_ft_ub
	@$(CXX) $(FLAGS) -fsanitize=address -fno-omit-frame-pointer -g -O1 -o t_ft_as test_fresh_table.cpp && ./t_ft_as > /dev/null && echo " ASan: clean"
clean:
	@rm -f t_ft_ub t_ft_as

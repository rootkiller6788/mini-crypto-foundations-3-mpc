# mini-universal-composability Makefile
# UC Framework -- Universal Composability (Canetti 2001/2020)
# Usage: make, make test, make examples, make clean

CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2 -Iinclude
LDFLAGS = -static -lm
SRC = src/uc_framework.c src/uc_itm.c src/uc_ideal.c src/uc_simulator.c src/uc_composition.c src/uc_protocols.c src/uc_commitment.c src/uc_zero_knowledge.c src/uc_mpc.c

.PHONY: all clean test examples run-examples

all: test examples

test: tests/test_framework tests/test_ideal tests/test_composition
	@echo "=== Running Tests ==="
	-./tests/test_framework
	-./tests/test_ideal
	-./tests/test_composition
	@echo "=== Tests complete ==="

examples: examples/example_commitment examples/example_coin_tossing examples/example_mpc
	@echo "=== Examples built ==="

tests/test_framework: tests/test_framework.c $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(SRC) -o $@

tests/test_ideal: tests/test_ideal.c $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(SRC) -o $@

tests/test_composition: tests/test_composition.c $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(SRC) -o $@

examples/example_commitment: examples/example_commitment.c $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(SRC) -o $@

examples/example_coin_tossing: examples/example_coin_tossing.c $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(SRC) -o $@

examples/example_mpc: examples/example_mpc.c $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) $< $(SRC) -o $@

run-examples: examples
	./examples/example_commitment
	./examples/example_coin_tossing
	./examples/example_mpc

clean:
	rm -f tests/test_framework tests/test_ideal tests/test_composition
	rm -f examples/example_commitment examples/example_coin_tossing examples/example_mpc
	rm -f src/*.o
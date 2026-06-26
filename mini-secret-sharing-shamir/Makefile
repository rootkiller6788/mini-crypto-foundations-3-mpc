# Makefile for mini-secret-sharing-shamir
# Shamir Secret Sharing Scheme — Complete Implementation

CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lm

SRC = $(wildcard src/*.c)
OBJ = $(SRC:.c=.o)
TEST_SRC = $(wildcard tests/*.c)
EXAMPLE_SRC = $(wildcard examples/*.c)
BENCH_SRC = $(wildcard benches/*.c)
DEMO_SRC = $(wildcard demos/*.c)

.PHONY: all test clean examples demos benches

all: libshamir.a

libshamir.a: $(OBJ)
	ar rcs $@ $^

src/%.o: src/%.c include/*.h
	$(CC) $(CFLAGS) -c $< -o $@

test: libshamir.a $(TEST_SRC)
	@for t in $(TEST_SRC); do 		name=$$(basename $$t); 		echo "Compiling $$name..."; 		$(CC) $(CFLAGS) $$t -L. -lshamir -o $$name $(LDFLAGS); 		echo "Running $$name..."; 		./$$name; 	done

examples: libshamir.a $(EXAMPLE_SRC)
	@for e in $(EXAMPLE_SRC); do 		name=$$(basename $$e); 		$(CC) $(CFLAGS) $$e -L. -lshamir -o $$name $(LDFLAGS); 		./$$name; 	done

benches: libshamir.a $(BENCH_SRC)
	@for b in $(BENCH_SRC); do 		name=$$(basename $$b); 		$(CC) $(CFLAGS) -O3 $$b -L. -lshamir -o $$name $(LDFLAGS); 		./$$name; 	done

demos: libshamir.a $(DEMO_SRC)
	@for d in $(DEMO_SRC); do 		name=$$(basename $$d); 		$(CC) $(CFLAGS) $$d -L. -lshamir -o $$name $(LDFLAGS); 		./$$name; 	done

clean:
	rm -f src/*.o libshamir.a
	rm -f tests/*.exe tests/*.out
	rm -f examples/*.exe
	rm -f benches/*.exe
	rm -f demos/*.exe

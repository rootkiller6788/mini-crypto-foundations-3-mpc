CC = gcc
CFLAGS = -Wall -Wextra -O2 -I./include
AR = ar

SRC = $(wildcard src/*.c)
OBJ = $(patsubst src/%.c,build/%.o,$(SRC))
LIB = build/libhonestvsdishonest.a

TEST_SRC = $(wildcard tests/*.c)
TEST_BIN = $(patsubst tests/%.c,build/test_%,$(TEST_SRC))

EXAMPLES_SRC = $(wildcard examples/*.c)
EXAMPLES_BIN = $(patsubst examples/%.c,build/example_%,$(EXAMPLES_SRC))

all: $(LIB) tests examples

$(LIB): $(OBJ)
	@mkdir -p build
	$(AR) rcs $@ $^

build/%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

# Individual test binaries (each has its own main)
tests: $(TEST_BIN)

build/test_%: tests/%.c $(LIB)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $< -Lbuild -lhonestvsdishonest -lm

test: tests
	@passed=0; failed=0; \
	for bin in $(TEST_BIN); do \
		echo "=== Running $$bin ==="; \
		if ./$$bin; then passed=$$((passed+1)); \
		else failed=$$((failed+1)); fi; \
		echo ""; \
	done; \
	echo "=== Test Summary: $$passed passed, $$failed failed ==="; \
	if [ $$failed -gt 0 ]; then exit 1; fi

# Examples
examples: $(EXAMPLES_BIN)

build/example_%: examples/%.c $(LIB)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $< -Lbuild -lhonestvsdishonest -lm

clean:
	rm -rf build/

distclean: clean
	rm -f tests/*.exe

run-examples: examples
	@for bin in $(EXAMPLES_BIN); do echo "=== $$bin ===" && ./$$bin && echo ""; done

.PHONY: all test tests clean distclean examples run-examples

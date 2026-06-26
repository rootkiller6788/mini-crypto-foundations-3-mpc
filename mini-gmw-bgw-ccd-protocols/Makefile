# Makefile for mini-gmw-bgw-ccd-protocols
# GMW · BGW · CCD — Three Foundational MPC Protocol Families
#
# Reference:
#   Goldreich, Micali, Wigderson (STOC 1987)
#   Ben-Or, Goldwasser, Wigderson (STOC 1988)
#   Cramer, Damgård, Nielsen (2015)

CC       = gcc
CFLAGS   = -std=c99 -Wall -Wextra -O2 -g
INCLUDES = -I include
LDFLAGS  = -lm

SRCDIR   = src
INCDIR   = include
TESTDIR  = tests
EXAMDIR  = examples
BUILDDIR = build

SRCS     = $(wildcard $(SRCDIR)/*.c)
OBJS     = $(patsubst $(SRCDIR)/%.c, $(BUILDDIR)/%.o, $(SRCS))

TESTS    = $(wildcard $(TESTDIR)/*.c)
TESTBINS = $(patsubst $(TESTDIR)/%.c, $(BUILDDIR)/test_%, $(TESTS))

EXAMPLES = $(wildcard $(EXAMDIR)/*.c)
EXAMBINS = $(patsubst $(EXAMDIR)/%.c, $(BUILDDIR)/example_%, $(EXAMPLES))

.PHONY: all clean test examples

all: $(OBJS)
	@echo "=== mini-gmw-bgw-ccd-protocols compiled successfully ==="
	@echo "  Source files: $(words $(SRCS))"
	@echo "  Object files: $(words $(OBJS))"
	@echo "  Run 'make test' for unit tests"
	@echo "  Run 'make examples' for end-to-end examples"

$(BUILDDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# ── Test targets ───────────────────────────────────────────

test: $(OBJS) $(TESTBINS)
	@echo "=== Running all tests ==="
	@passed=0; failed=0; \
	for t in $(TESTBINS); do \
		echo "--- $$t ---"; \
		if ./$$t; then passed=$$((passed+1)); \
		else failed=$$((failed+1)); fi; \
	done; \
	echo "=== Results: $$passed passed, $$failed failed ==="; \
	[ $$failed -eq 0 ] || exit 1

$(BUILDDIR)/test_%: $(TESTDIR)/%.c $(OBJS)
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) -o $@ $(LDFLAGS)

# ── Example targets ────────────────────────────────────────

examples: $(OBJS) $(EXAMBINS)
	@echo "=== Running all examples ==="
	@for e in $(EXAMBINS); do \
		echo "--- $$e ---"; \
		./$$e || exit 1; \
	done

$(BUILDDIR)/example_%: $(EXAMDIR)/%.c $(OBJS)
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) -o $@ $(LDFLAGS)

# ── Benchmarks ─────────────────────────────────────────────

bench: $(OBJS)
	@mkdir -p $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) benches/bench_all.c $(OBJS) -o $(BUILDDIR)/bench_all $(LDFLAGS)
	./$(BUILDDIR)/bench_all

# ── Clean ──────────────────────────────────────────────────

clean:
	rm -rf $(BUILDDIR)
	@echo "Clean complete."

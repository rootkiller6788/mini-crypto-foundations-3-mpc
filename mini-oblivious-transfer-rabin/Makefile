# Makefile for mini-oblivious-transfer-rabin
# Implements Rabin's Oblivious Transfer (1981), RSA-based OT,
# IKNP OT Extension, Garbled Circuit integration.
#
# Reference courses: MIT 6.857, Stanford CS355, Berkeley CS276, Princeton COS 433

CC       := gcc
CFLAGS   := -std=c99 -Wall -Wextra -pedantic -O2 -g
INCLUDES := -Iinclude
LDFLAGS  := -lm

SRCDIR   := src
BUILDDIR := build
TESTDIR  := tests
EXAMPLEDIR := examples
DEMODIR  := demos
BENCHDIR := benches

# Source files
SRCS     := $(wildcard $(SRCDIR)/*.c)
OBJS     := $(patsubst $(SRCDIR)/%.c, $(BUILDDIR)/%.o, $(SRCS))

# Test files
TESTSRCS := $(wildcard $(TESTDIR)/*.c)
TESTOBJS := $(patsubst $(TESTDIR)/%.c, $(BUILDDIR)/test_%.o, $(TESTSRCS))
TESTBINS := $(patsubst $(TESTDIR)/%.c, $(BUILDDIR)/test_%, $(TESTSRCS))

# Example files
EXAMPLESRCS := $(wildcard $(EXAMPLEDIR)/*.c)
EXAMPLEBINS := $(patsubst $(EXAMPLEDIR)/%.c, $(BUILDDIR)/example_%, $(EXAMPLESRCS))

# Demo files
DEMOSRCS := $(wildcard $(DEMODIR)/*.c)
DEMOBINS := $(patsubst $(DEMODIR)/%.c, $(BUILDDIR)/demo_%, $(DEMOSRCS))

.PHONY: all clean test examples demos check

all: $(TESTBINS) $(EXAMPLEBINS) $(DEMOBINS)

# Build object files
$(BUILDDIR)/%.o: $(SRCDIR)/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Build test binaries
$(BUILDDIR)/test_%: $(TESTDIR)/%.c $(OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) -o $@ $(LDFLAGS)

# Build example binaries
$(BUILDDIR)/example_%: $(EXAMPLEDIR)/%.c $(OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) -o $@ $(LDFLAGS)

# Build demo binaries
$(BUILDDIR)/demo_%: $(DEMODIR)/%.c $(OBJS) | $(BUILDDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) -o $@ $(LDFLAGS)

# Ensure build directory exists
$(BUILDDIR):
	mkdir -p $(BUILDDIR)

# Compile check (no linking)
check: $(OBJS)

# Run tests
test: $(TESTBINS)
	@echo "=== Running OT Module Tests ==="
	@for t in $(TESTBINS); do echo ""; echo "--- $$(basename $$t) ---"; $$t || exit 1; done
	@echo ""
	@echo "=== All tests passed ==="

# Run examples
examples: $(EXAMPLEBINS)
	@echo "=== Running OT Module Examples ==="
	@for e in $(EXAMPLEBINS); do echo ""; echo "--- $$(basename $$e) ---"; $$e || exit 1; done

# Run demos
demos: $(DEMOBINS)
	@echo "=== Running OT Module Demos ==="
	@for d in $(DEMOBINS); do echo ""; echo "--- $$(basename $$d) ---"; $$d || exit 1; done

# Clean build artifacts
clean:
	rm -rf $(BUILDDIR)

# Line count
lines:
	@echo "include/ + src/ total lines:"
	@cat include/*.h src/*.c | wc -l

help:
	@echo "Targets:"
	@echo "  make          - Build everything"
	@echo "  make test     - Build and run tests"
	@echo "  make examples - Build and run examples"
	@echo "  make demos    - Build and run demos"
	@echo "  make check    - Compile check only"
	@echo "  make lines    - Count lines in include/ + src/"
	@echo "  make clean    - Remove build artifacts"
	@echo "  make help     - Show this help"

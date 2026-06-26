# Yao's Garbled Circuits - Makefile
# Course Mapping: Stanford CS355, MIT 6.875, Berkeley CS276, Princeton COS 551

CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -O2 -g
INCLUDES = -Iinclude
LDFLAGS = -lm

SRCDIR = src
INCDIR = include
TSTDIR = tests
EXADIR = examples
BINDIR = build

SRCS = $(wildcard $(SRCDIR)/*.c)
OBJS = $(patsubst $(SRCDIR)/%.c,$(BINDIR)/%.o,$(SRCS))
TESTS = $(wildcard $(TSTDIR)/*.c)
TESTBINS = $(patsubst $(TSTDIR)/%.c,$(BINDIR)/%,$(TESTS))
EXAMPLES = $(wildcard $(EXADIR)/*.c)
EXAMPLEBINS = $(patsubst $(EXADIR)/%.c,$(BINDIR)/%,$(EXAMPLES))

.PHONY: all test examples clean

all: test examples

$(BINDIR):
	mkdir -p $(BINDIR)

$(BINDIR)/%.o: $(SRCDIR)/%.c | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(BINDIR)/%: $(TSTDIR)/%.c $(OBJS) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) $(LDFLAGS) -o $@

$(BINDIR)/%: $(EXADIR)/%.c $(OBJS) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJS) $(LDFLAGS) -o $@

test: $(TESTBINS)
	@for t in $(TESTBINS); do echo "Running $$t..."; $$t || exit 1; done
	@echo "=== All tests passed ==="

examples: $(EXAMPLEBINS)
	@for e in $(EXAMPLEBINS); do echo "=== Running $$e ==="; $$e; done

clean:
	rm -rf $(BINDIR)

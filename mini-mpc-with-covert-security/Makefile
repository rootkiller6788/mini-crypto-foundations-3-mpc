# Makefile — mini-mpc-with-covert-security
# Covert-Secure Multi-Party Computation Implementation
#
# Reference:
#   Aumann & Lindell, TCC 2007
#   Yao, FOCS 1986
#   Shamir, CACM 1979

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g
LDFLAGS  = -lm -Lsrc
INCLUDES = -Iinclude

SRCDIR   = src
INCDIR   = include
OBJDIR   = build
TESTDIR  = tests
EXAMPLEDIR = examples
BINDIR   = bin

# Source files
SRCS     = $(SRCDIR)/secret_sharing.c \
           $(SRCDIR)/commitment.c \
           $(SRCDIR)/oblivious_transfer.c \
           $(SRCDIR)/garbled_circuit.c \
           $(SRCDIR)/mpc_covert.c

HEADERS  = $(INCDIR)/secret_sharing.h \
           $(INCDIR)/commitment.h \
           $(INCDIR)/oblivious_transfer.h \
           $(INCDIR)/garbled_circuit.h \
           $(INCDIR)/mpc_covert.h

OBJS     = $(SRCS:$(SRCDIR)/%.c=$(OBJDIR)/%.o)

# Library
LIB      = $(BINDIR)/libmpc_covert.a

# Test binary
TEST_SRC = $(TESTDIR)/test_all.c
TEST_BIN = $(BINDIR)/test_all

# Example binaries
EXAMPLE_BINS = $(BINDIR)/example_millionaire \
               $(BINDIR)/example_auction \
               $(BINDIR)/example_psi

# ── Targets ──────────────────────────────────────────────────────

.PHONY: all test clean examples lib

all: lib test examples

# Create directories
$(OBJDIR):
	mkdir -p $(OBJDIR)

$(BINDIR):
	mkdir -p $(BINDIR)

# ── Library ──────────────────────────────────────────────────────

lib: $(BINDIR) $(OBJDIR) $(LIB)

$(LIB): $(OBJS)
	ar rcs $@ $^

$(OBJDIR)/%.o: $(SRCDIR)/%.c $(HEADERS) | $(OBJDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# ── Test ─────────────────────────────────────────────────────────

test: $(TEST_BIN)
	$(TEST_BIN)

$(TEST_BIN): $(TEST_SRC) $(LIB) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $(TEST_SRC) -L$(BINDIR) -lmpc_covert $(LDFLAGS) -o $@

# ── Examples ─────────────────────────────────────────────────────

examples: $(EXAMPLE_BINS)

$(BINDIR)/example_millionaire: $(EXAMPLEDIR)/example_millionaire.c $(LIB) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BINDIR) -lmpc_covert $(LDFLAGS) -o $@

$(BINDIR)/example_auction: $(EXAMPLEDIR)/example_auction.c $(LIB) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BINDIR) -lmpc_covert $(LDFLAGS) -o $@

$(BINDIR)/example_psi: $(EXAMPLEDIR)/example_psi.c $(LIB) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< -L$(BINDIR) -lmpc_covert $(LDFLAGS) -o $@

# ── Clean ────────────────────────────────────────────────────────

clean:
	rm -rf $(OBJDIR) $(BINDIR)

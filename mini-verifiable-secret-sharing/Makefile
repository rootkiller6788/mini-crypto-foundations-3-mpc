# Makefile for mini-verifiable-secret-sharing
# Verifiable Secret Sharing ? Shamir, Feldman, Pedersen + Advanced
#
# Reference: Shamir (1979), Feldman (FOCS 1987), Pedersen (CRYPTO 1991)
# Courses: MIT 6.876, Stanford CS355, Berkeley CS276, ETH 263-4650

CC       = gcc
CFLAGS   = -Wall -Wextra -std=c11 -O2 -g
INCLUDES = -Iinclude
LDFLAGS  = -lm

SRCDIR   = src
TESTDIR  = tests
EXDIR    = examples
BINDIR   = build

SOURCES  = $(wildcard $(SRCDIR)/*.c)
OBJECTS  = $(SOURCES:$(SRCDIR)/%.c=$(BINDIR)/%.o)

TESTS    = $(wildcard $(TESTDIR)/*.c)
TESTBINS = $(TESTS:$(TESTDIR)/%.c=$(BINDIR)/test_%)

EXAMPLES = $(wildcard $(EXDIR)/*.c)
EXBINS   = $(EXAMPLES:$(EXDIR)/%.c=$(BINDIR)/example_%)

.PHONY: all clean test examples lib

all: lib

lib: $(OBJECTS)
	@echo "[AR] libvss.a"
	@ar rcs $(BINDIR)/libvss.a $(OBJECTS)

$(BINDIR)/%.o: $(SRCDIR)/%.c | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(BINDIR)/test_%: $(TESTDIR)/%.c $(OBJECTS) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/example_%: $(EXDIR)/%.c $(OBJECTS) | $(BINDIR)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR):
	@mkdir -p $(BINDIR)

test: $(TESTBINS)
	@echo "=== Running Tests ==="
	@passed=0; failed=0; \
	for t in $(TESTBINS); do \
		if $$t; then \
			passed=$$((passed+1)); \
		else \
			failed=$$((failed+1)); \
		fi; \
	done; \
	echo "=== Results: $$passed passed, $$failed failed ==="; \
	test $$failed -eq 0

examples: $(EXBINS)
	@echo "=== Running Examples ==="
	@for e in $(EXBINS); do \
		echo "--- $$(basename $$e) ---"; \
		$$e; \
	done

clean:
	@rm -rf $(BINDIR)

-include $(OBJECTS:.o=.d)

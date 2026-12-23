CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -g -Wall -Wextra -Werror -pedantic
LDLIBS  := -lm
B       := build
HEADERS := $(wildcard src/*.h tools/*.h)

PROGS :=
TESTS :=

.PHONY: all test clean
all: $(PROGS:%=$(B)/%)

.SECONDEXPANSION:
$(B)/%: $$($$*_SRC) $(HEADERS)
	@mkdir -p $(B)
	$(CC) $(CFLAGS) -o $@ $($*_SRC) $(LDLIBS)

test: all $(TESTS:%=$(B)/%)
	@for t in $(TESTS); do $(B)/$$t || exit 1; done

clean:
	rm -rf $(B)
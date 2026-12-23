CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -g -Wall -Wextra -Werror -pedantic
LDLIBS  := -lm
B       := build
HEADERS := $(wildcard src/*.h tools/*.h)

FRAME := tools/frame.c src/pcapw.c
test_decode_SRC := tests/test_decode.c $(FRAME) src/decode.c

PROGS :=
TESTS := test_decode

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
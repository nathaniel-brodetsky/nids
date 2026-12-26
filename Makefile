CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -g -Wall -Wextra -Werror -pedantic
LDLIBS  := -lm
B       := build
HEADERS := $(wildcard src/*.h tools/*.h)

DETECT := src/detect.c src/table.c src/beacon.c src/decode.c
FRAME := tools/frame.c src/pcapw.c
test_decode_SRC := tests/test_decode.c $(FRAME) src/decode.c
test_detect_SRC := tests/test_detect.c $(DETECT)
test_beacon_SRC := tests/test_beacon.c $(DETECT)
rhythm_eval_SRC := tools/rhythm_eval.c src/beacon.c src/table.c

PROGS := rhythm_eval
TESTS := test_decode test_detect test_beacon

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
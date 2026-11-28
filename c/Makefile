# Build the Cairn library test. `make check` runs vectors, `make huge` adds 2^32.
ifeq ($(origin CC),default)
CC = gcc
endif
CFLAGS ?= -O2
CFLAGS += -std=c23 -Wall -Wextra -Wpedantic

# Use memset_explicit when libc has it, else cairn.c falls back to a volatile loop.
HAVE_MSE := $(shell printf '#include <string.h>\nint main(void){char b[4];memset_explicit(b,0,4);return b[0];}\n' | \
	$(CC) -std=c23 -Werror -x c - -o /dev/null 2>/dev/null && echo 1)
ifeq ($(HAVE_MSE),1)
CFLAGS += -DCAIRN_HAVE_MEMSET_EXPLICIT
endif

.PHONY: all check huge clean

all: test

test: test.o cairn.o
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c cairn.h
	$(CC) $(CFLAGS) -c -o $@ $<

check: test
	./test

huge: test
	./test --huge

clean:
	rm -f test *.o

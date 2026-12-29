CC ?= gcc
CFLAGS ?= -O2 -fPIC -shared

all: lib.so

lib.so: payload.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f lib.so

.PHONY: all clean

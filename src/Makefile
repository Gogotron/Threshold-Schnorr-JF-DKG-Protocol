INCDIR = ../include
CPPFLAGS = -D_GNU_SOURCE
CFLAGS = -Wall -Wextra -std=c11 -O0 -g -I$(INCDIR)
LDFLAGS = -lcrypto

all: main

main: main.o network.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

main.o: main.c $(INCDIR)/network.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

network.o: network.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f test *.o main

.PHONY: all clean

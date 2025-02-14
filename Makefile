CPPFLAGS = -D_GNU_SOURCE
CFLAGS = -Wall -Wextra -std=c11 -O0 -g
LDFLAGS = -lcrypto

all: main

main: main.o network.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

main.o: main.c network.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

network.o: network.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f test *.o main

.PHONY: all clean

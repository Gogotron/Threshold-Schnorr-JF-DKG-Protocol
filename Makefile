CPPFLAGS = -D_GNU_SOURCE
CFLAGS = -Wall -Wextra -std=c11 -O0 -g
LDFLAGS = -lcrypto

all: main

main: main.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

main.o: main.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f test *.o main

.PHONY: all clean

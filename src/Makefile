INCDIR = ../include
CPPFLAGS = -D_GNU_SOURCE
CFLAGS = -Wall -Wextra -std=c11 -O0 -g -I$(INCDIR)
LDFLAGS = -lcrypto

all: main

main: main.o dkg.o schnorr.o network.o poly.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

main.o: main.c $(INCDIR)/dkg.h $(INCDIR)/network.h $(INCDIR)/schnorr.h $(INCDIR)/structures.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

network.o: network.c $(INCDIR)/network.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

dkg.o: dkg.c $(INCDIR)/dkg.h $(INCDIR)/network.h $(INCDIR)/structures.h $(INCDIR)/poly.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

poly.o: poly.c $(INCDIR)/poly.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

schnorr.o: schnorr.c $(INCDIR)/dkg.h $(INCDIR)/network.h $(INCDIR)/poly.h $(INCDIR)/structures.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f test *.o main

.PHONY: all clean

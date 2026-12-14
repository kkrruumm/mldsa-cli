.POSIX:

PREFIX = /usr/local
BINDIR = $(PREFIX)/bin
MLDSA_NATIVE = vendor/mldsa-native/mldsa

all: mldsa-cli

# mldsa-native is compiled into mldsa.c so its rebuilt if that changes
mldsa-cli: mldsa.c $(MLDSA_NATIVE)/mldsa_native.c $(MLDSA_NATIVE)/mldsa_native.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -I$(MLDSA_NATIVE) -o $@ mldsa.c $(LDFLAGS)

install: mldsa-cli
	mkdir -p $(DESTDIR)$(BINDIR)
	cp -f mldsa-cli $(DESTDIR)$(BINDIR)/mldsa-cli
	chmod 755 $(DESTDIR)$(BINDIR)/mldsa-cli

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/mldsa-cli

clean:
	rm -f mldsa-cli

.PHONY: all install uninstall clean

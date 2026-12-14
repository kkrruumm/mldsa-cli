# mldsa-cli

A small command-line frontend to [mldsa-native](https://github.com/pq-code-package/mldsa-native) for ML-DSA-87 (FIPS 204) keys and siguatures written in C90

This needed to exist because most ML-DSA tools seem to pull in rather ridiculous dependencies like Python at build time, and I didn't want to introduce Python into the [Basix Linux](https://basixlinux.org/) base system, given this is part of its package managers repo signature setup.

This was written kinda haphazardly and with a *lot* of input from friends, thanks to Lenny, Alex, Rosy, and shep.

Full disclosure, I am somewhat new to C so this may be of questionable quality, so you'll just have to take the "a handful of my more qualified friends looked over this" claim to safety with a grain of salt or whatever you prefer to put on your food.

I'm a bit scared to make any assertion as to portability, but this should work on any system worth using. MacOS and Windows are currently untested, and Windows is unsupported period. Things considered in-scope would be the BSD family and Linux.

# Building

mldsa-native needs to be imported with `scripts/import-mldsa-native`, which expects a release tag and the commit that tag should point at. It will clone that, check that the commit matches, and copy the library into `vendor/mldsa-native`. Example:

```
./scripts/import-mldsa-native v2.1.0 c9999d77599a9f0f0281ad745ad59a83f177b22c
make
make install # installs to /usr/local/bin by default
```

`make install` respects PREFIX, BINDIR, and DESTDIR, and `make uninstall` will remove the binary.

The makefile is plain POSIX make, so the default compiler is `c99`. If you want to, pass in your own `CC`, ``CFLAGS``, and ``LDFLAGS`` as per typical.

For example:

```
make CC=cc CFLAGS="-O2 -fstack-protector-strong -fPIE" \
     LDFLAGS="-pie -Wl,-z,relro,-z,now"
```

# Usage

```
umask 077
mldsa-cli keygen > secret               # new secret key
mldsa-cli pubkey < secret > public      # its public key
mldsa-cli sign file < secret > file.sig # sign file
mldsa-cli verify public file file.sig   # check a signature
```

Very strictly, secret keys are only read over stdin and written to stdout. This should enable the user to keep this inside of pipe and redirects. The tool will not read a secret key from a terminal or write one to a terminal out due to Security Concerns^tm.

Files to sign or verify are read in 64KiB chunks, files of any size should work without dumping the entire thing into memory ~~[unlike some other junk ive made](https://github.com/kkrruumm/bshdb)~~.

# Exit codes

* `0` - Success (for `verify`, this means the signature is valid)
* `1` - The signature failed to verify
* `2` - Anything else, bad arguments, the square didn't go in the square hole, wrong sized key or signature, etc.

Any nonzero exit from `verify` should be considered a failure.

# File formats

All files are raw. No headers, no encoding.

* Secret key - 32 bytes in size. This is the FIPS 204 seed that the key is derived from.
* Public key - 2592 bytes in size. This is your encoded ML-DSA-87 pubkey.
* Signature - 4627 bytes in size. This is your encoded ML-DSA-87 signature.

This is kinda somewhat important because inputs need to be exactly the right size, if your file is too big or too small, it will be rejected.

# Interop

Signatures are pure ML-DSA-87 with an empty context string. This should verify with any conformist FIPS 204 implementation.

Signing is hedged, randomness will come from `getentropy(3)`.

Internally, the tool computes the FIPS 204 message rep. `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 | 0x00 | M, 64)` while streaming the file and will then use mldsa-natives external-mu sign and verify functions.

# Security

I'd sure hope so, but, yknow, C.

* Key generation runs mldsa-natives pairwise consistency test
* All secret stuffs is kept in one buffer which gets nuked on normal exit, `exit()`, and from a handler for every fatal signal that is actually able to be caught. The handler for this runs on its own stack, so it should still work even after a stack overflow. `SIGKILL`, however, cannot be caught.
* Coredumps are disabled with `RLIMIT_CORE`.
* This tool is pretty small, audit it and bitch at me when you find that I've done something egregious. This doesn't mean have your LLM bitch at me on your behalf.

# Notes

* You should probably set `umask 077` prior to running `keygen`. Since the systems shell is what creates the output file as opposed to this tool, a normal umask of 022 will result in a secret key that is globally readable.
* Other processes that are running as the same user as this can read its memory. Use a dedicated user or run it on a machine where it doesn't matter, if you care that much.
* Memory may be written to swap, keep this in mind.
* Probably more stuff I'm missing.

# Contributing

If you're going to send a PR, it shouldn't be vibecoded slop. The unfortunate reality is that `<insert_llm_here>` thinking it understands what it's looking at plus an engineer who doesn't is catastrophic, especially in the context of stuff like this.

Portability is also a concern. While this was written to be used by my Linux distributions [package manager](https://github.com/kkrruumm/bpm), in an ideal world this will work on pretty much any unix-like. Try to keep this in mind.

This is meant to be small. Software that is large, difficult to contextualize let alone audit, and cumbersome to maintain, is worthless.

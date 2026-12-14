/*
 * ML-DSA-87 (FIPS204) keys and sigs via mldsa-native
 *
 *      mldsa-cli keygen    new secret key on stdout
 *      mldsa-cli pubkey    public key for the secret on stdin
 *      mldsa-cli sign <file>   what do you think this does
 *      mldsa verify <pubkey> <file> <signature> consult above comment
 *
 * a secret key is the 32 byte seed FIPS204 derives everything else from
 * pubkeys (2592 bytes) and signatures (4627 bytes) are raw encodes
 * secret keys are only via stdin and out on stdout so they stay inside pipes
 *
 * signing is hedged with an empty context string and the randomness is via getentropy(3)
 * files are read in chunks, never all at once, however big they are
 *
 * exit codes:
 *      0 - success
 *      1 - sig failed to verify
 *      2 - whatever else
*/
#define _DEFAULT_SOURCE

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX mldsa87
#define MLD_CONFIG_KEYGEN_PCT
#include "mldsa_native.h"

/* enums becuase the monolithic source #undefs these macros at the end */
enum {
    SEED_BYTES = MLDSA_SEEDBYTES,
    TR_BYTES = MLDSA_TRBYTES,
    MU_BYTES = MLDSA_CRHBYTES,
    PK_BYTES = MLDSA87_PUBLICKEYBYTES,
    SK_BYTES = MLDSA87_SECRETKEYBYTES,
    SIG_BYTES = MLDSA87_BYTES,
    BAD_SIGNATURE = MLD_ERR_INVALID_SIGNATURE
};

#if MLD_CONFIG_PARAMETER_SET != 87 || MLDSA_SEEDBYTES != 32 || MLDSA_TRBYTES != 64 || \
    MLDSA_CRHBYTES != 64 || MLDSA87_PUBLICKEYBYTES != 2592 || MLDSA87_SECRETKEYBYTES != 4896 || \
    MLDSA87_BYTES != 4627
#error "these are not in the ML-DSA-87 sizes"
#endif

#include "mldsa_native.c"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

/* all secrets are here so there's only one thing to wipe */
static struct {
    uint8_t seed[SEED_BYTES];
    uint8_t sk[SK_BYTES];
} secret;

static uint8_t pk[PK_BYTES], sig[SIG_BYTES], mu[MU_BYTES];

/* the signal handlers own stack so even if there's a stack overflow itll still wipe */
static uint8_t altstack[65536];

/*
 * via a volatile pointer, the compiler shouldnt drop this and
 * with no library call it should be safe in a signal handler
 *
 * using the words "should be" in this context is terrifying but fuck C
*/
static void wipe(void) {
    volatile uint8_t *p = (volatile uint8_t *)&secret;
    size_t i;

    for (i = 0; i < sizeof secret; i++) {
        p[i] = 0;
    }
}

/* wipes and then dies of the same signal */
static void wipe_and_die(int sig_no) {
    wipe();
    signal(sig_no, SIG_DFL);
    raise(sig_no);
}

static void die(const char *what, const char *why) {
    fprintf(stderr, "mldsa-cli: %s: %s\n", what, why);
    exit(2);
}

/* mldsa-natives source of random for new seeds and the signing hedge */
int randombytes(uint8_t *out, size_t outlen) {
    /* getentropy(3) will wait for the kernel pool to be ready and only does 256 bytes at one time */
    while (outlen > 0) {
        size_t n = outlen < 256 ? outlen : 256;
        if (getentropy(out,n) != 0) {
            return -1;
        }
        out += n;
        outlen -= n;
    }
    return 0;
}

/* specifically len bytes from fd followed by the end of the file or die */
static void read_exact(int fd, uint8_t *buf, size_t len, const char *what) {
    size_t got = 0;
    ssize_t n;
    uint8_t extra;

    while (got < len) {
        n = read(fd, buf + got, len - got);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            die(what, n == 0 ? "too short" : strerror(errno));
        }
        got += (size_t)n;
    }

    do {
        n = read(fd, &extra, 1);
    } while (n < 0 && errno == EINTR);
    if (n != 0) {
        die(what, n > 0 ? "too long" : strerror(errno));
    }
}

/* the whol of path, which needs to be specifically len bytes long */
static void read_sized(const char *path, uint8_t *buf, size_t len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        die(path, strerror(errno));
    }
    read_exact(fd, buf, len, path);
    close(fd);
}

/*
 * the FIPS204 message rep of path for the pubkey in pk read out in cunks
 * mu = SHAKE256(tr || 0 || 0 || M, 64) with tr = SHAKE256(pk, 64)
 *
 * the two zero bytes are pure ML-DSA and an empty context string
*/
static void message_mu(const char *path) {
    static const uint8_t pure_no_context[2] = { 0, 0 };
    uint8_t tr[TR_BYTES], buf[65536];
    mld_shake256ctx state;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0) {
        die(path, strerror(errno));
    }

    mldsa87_shake256_init(&state);
    mldsa87_shake256_absorb(&state, pk, sizeof pk);
    mldsa87_shake256_finalize(&state);
    mldsa87_shake256_squeeze(tr, sizeof tr, &state);
    mldsa87_shake256_release(&state);

    mldsa87_shake256_init(&state);
    mldsa87_shake256_absorb(&state, tr, sizeof tr);
    mldsa87_shake256_absorb(&state, pure_no_context, sizeof pure_no_context);
    for (;;) {
        n = read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0) {
            die(path, strerror(errno));
        }
        if (n == 0) {
            break;
        }
        mldsa87_shake256_absorb(&state, buf, (size_t)n);
    }
    mldsa87_shake256_finalize(&state);
    mldsa87_shake256_squeeze(mu, sizeof mu, &state);
    mldsa87_shake256_release(&state);
    close(fd);
}

/* buf to stdout */
static void write_out(const uint8_t *buf, size_t len) {
    ssize_t n;

    while (len > 0) {
        n = write(STDOUT_FILENO, buf, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            die("stdout", n < 0 ? strerror(errno) : "nothing written");
        }
        buf += n;
        len -= (size_t)n;
    }

    if (close(STDOUT_FILENO) != 0) {
        die("stdout", strerror(errno));
    }
}

/*
 * signals aren't the same across like linux/bsd/posix and there's apparently also
 * some bullshit called XSI, so these all need to be handled to try to make sure
 * the memory this uses is wiped regardless of how it exits
*/
static const int fatal_signals[] = {
    SIGABRT, SIGALRM, SIGBUS, SIGFPE, SIGHUP, SIGILL, SIGINT, SIGPIPE, SIGQUIT,
    SIGSEGV, SIGTERM, SIGUSR1, SIGUSR2,
#ifdef SIGXCPU
    SIGSYS, SIGTRAP, SIGVTALRM, SIGXCPU, SIGXFSZ,
#endif
#ifdef SIGPROF
    SIGPROF,
#endif
#ifdef SIGPOLL
    SIGPOLL,
#endif
#ifdef __linux__
    SIGSTKFLT, SIGPWR,
#endif
};

/* a signal already ignored when we started (SIGINT for cmd &) stays ignored */
static void catch_signal(int sig_no, const struct sigaction *sa) {
    struct sigaction old;

    if (sigaction(sig_no, NULL, &old) != 0 ||
            (old.sa_handler != SIG_IGN && sigaction(sig_no, sa, NULL) != 0)) {
        die("sigaction", strerror(errno));
    }
}

/*
 * wipe on every way this might exit that can be caught, atexit for exit() and returning
 * from main, every signal above on their own stack so even stack overflows hit this
 * SIGKILL, however, cannot be caught but whatever
*/
static void guard_secrets(void) {
    struct sigaction sa;
    stack_t ss;
    size_t i;

    if (atexit(wipe) != 0) {
        die("atexit", "failed");
    }

    /* fields assigned by name, the ordering in stack_t will differ between systems */
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = altstack;
    ss.ss_size = sizeof altstack;
    if (sigaltstack(&ss, NULL) != 0) {
        die("sigaltstack", strerror(errno));
    }

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = wipe_and_die;
    sa.sa_flags = SA_ONSTACK;
    sigfillset(&sa.sa_mask);

    for (i = 0; i < sizeof fatal_signals / sizeof fatal_signals[0]; i++) {
        catch_signal(fatal_signals[i], &sa);
    }
#ifdef SIGRTMIN
    {
        int s;
        for (s = SIGRTMIN; s <= SIGRTMAX; s++) {
            catch_signal(s, &sa);
        }
    }
#endif
}

/* secret key from stdin into sk and pk */
static void load_secret(void) {
    if (isatty(STDIN_FILENO)) {
        die("stdin", "the secret key needs to come form a pipe or file, not a terminal");
    }
    read_exact(STDIN_FILENO, secret.seed, sizeof secret.seed, "secret key");
    if (mldsa87_keypair_internal(pk, secret.sk, secret.seed) != 0) {
        die("secret key", "deriving the keypair failed");
    }
}

static int keygen(void) {
    if (isatty(STDOUT_FILENO)) {
        die("stdout", "refusing to write secret key to a terminal");
    }
    if (randombytes(secret.seed, sizeof secret.seed) != 0) {
        die("getentropy", strerror(errno));
    }

    if (mldsa87_keypair_internal(pk, secret.sk, secret.seed) != 0) {
        die("keygen", "deriving the keypair failed");
    }

    write_out(secret.seed, sizeof secret.seed);
    return 0;
}

static int pubkey(void) {
    load_secret();
    write_out(pk, sizeof pk);
    return 0;
}

static int sign(const char *path) {
    load_secret();
    message_mu(path);
    if (mldsa87_signature_extmu(sig, mu, secret.sk) != 0) {
        die(path, "signing failed");
    }

    if (mldsa87_verify_extmu(sig, mu, pk) != 0) {
        die(path, "the new signature doesn't verify");
    }

    write_out(sig, sizeof sig);
    return 0;
}

static int verify(const char *pk_path, const char *path, const char *sig_path) {
    int ret;

    read_sized(pk_path, pk, sizeof pk);
    read_sized(sig_path, sig, sizeof sig);
    message_mu(path);

    ret = mldsa87_verify_extmu(sig, mu, pk);
    if (ret == BAD_SIGNATURE) {
        fprintf(stderr, "mldsa-cli: %s: bad signature\n", path);
        return 1;
    }

    if (ret != 0) {
        die(path, "verification failed");
    }

    return 0;
}

int main(int argc, char **argv) {
    struct rlimit nocore = { 0, 0 };

    /* a coredump would probably contain the key */
    if (setrlimit(RLIMIT_CORE, &nocore) != 0) {
        die("setrlimit", strerror(errno));
    }
    guard_secrets();

    if (argc == 2 && strcmp(argv[1], "keygen") == 0) {
        return keygen();
    }
    if (argc == 2 && strcmp(argv[1], "pubkey") == 0) {
        return pubkey();
    }
    if (argc == 3 && strcmp(argv[1], "sign") == 0) {
        return sign(argv[2]);
    }
    if (argc == 5 && strcmp(argv[1], "verify") == 0) {
        return verify(argv[2], argv[3], argv[4]);
    }

    fprintf(stderr, "usage: mldsa-cli keygen > secret\n"
            "    mldsa-cli pubkey < secret > public\n"
            "    mldsa-cli sign <file> < secret > signature\n"
            "    mldsa-cli verify <public> <file> <signature>\n");

    return 2;
}

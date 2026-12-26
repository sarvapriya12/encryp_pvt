#include <stdlib.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <bcrypt.h>

void f(unsigned char *d, unsigned char *k) {
    rand();  // want: libc-rand
    RAND_bytes(k, 32);  // want: OpenSSL-RAND
    EVP_RAND_fetch(NULL, "CTR-DRBG", NULL);  // want: CTR_DRBG
    EVP_RAND_fetch(NULL, "HASH-DRBG", NULL);  // want: Hash_DRBG
    EVP_RAND_fetch(NULL, "HMAC-DRBG", NULL);  // want: HMAC_DRBG
    BCryptOpenAlgorithmProvider(&h, BCRYPT_RNG_DUAL_EC_ALGORITHM, NULL, 0);  // want: Dual_EC_DRBG
}

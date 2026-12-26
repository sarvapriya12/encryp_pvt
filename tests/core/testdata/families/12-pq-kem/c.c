#include <openssl/evp.h>

void f(unsigned char *d, unsigned char *k) {
    EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);  // want: ML-KEM-768
}

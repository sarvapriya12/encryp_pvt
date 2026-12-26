#include <openssl/evp.h>
#include <argon2.h>

void f(unsigned char *d, unsigned char *k) {
    EVP_BytesToKey(EVP_aes_128_cbc(), EVP_md5(), NULL, d, 16, 1, k, k);  // want: EVP_BytesToKey
    argon2d_hash_raw(2, 65536, 1, d, 8, k, 16, k, 32);  // want: Argon2d
}

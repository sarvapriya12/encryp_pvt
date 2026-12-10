// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
#include <openssl/aes.h>

void misuse(AES_KEY *k) {
    AES_set_encrypt_key("0123456789abcdef", 128, k);
}

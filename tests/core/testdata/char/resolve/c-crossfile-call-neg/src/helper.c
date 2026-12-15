#include <openssl/evp.h>
static void inner(const char *y) { EVP_get_digestbyname(y); }

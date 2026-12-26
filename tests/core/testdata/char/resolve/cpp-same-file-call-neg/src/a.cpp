#include <openssl/evp.h>
void inner(const char *y) { EVP_get_digestbyname(y); }
void run(void) { ns::inner("md5"); }

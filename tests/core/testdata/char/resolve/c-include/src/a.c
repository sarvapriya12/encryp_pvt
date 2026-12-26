#include <openssl/evp.h>
#include "x.h"
void f(void) { EVP_get_digestbyname(ALG); }

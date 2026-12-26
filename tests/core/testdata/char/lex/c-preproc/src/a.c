#include <stddef.h>
#if 0
void disabled(void) {}
#else
static void f(const unsigned char *d, size_t n, unsigned char *out) {
    MD5(d, n, out);
}
#endif

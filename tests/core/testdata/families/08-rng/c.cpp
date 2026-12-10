#include <random>

void f(unsigned char *d, unsigned char *k) {
    std::mt19937 gen(1);  // want: MT19937
    std::random_device rd;  // want: OS-CSPRNG
}

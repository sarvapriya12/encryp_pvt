void f(const unsigned char *d, unsigned long n, unsigned char *out) {
    const char *s = R"(hello "world")";
    MD5(d, n, out);
}

import java.security.MessageDigest;

class A {
    static void h(String alg, int n) throws Exception {
        if (n > 0) {
            h("MD5", n - 1);
            return;
        }
        MessageDigest.getInstance(alg);
    }
}

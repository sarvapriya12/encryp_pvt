import java.security.MessageDigest;

class A {
    String alg;
    A() {
        String alg;
        alg = "MD5";
    }
    void run() throws Exception {
        MessageDigest.getInstance(alg);
    }
}

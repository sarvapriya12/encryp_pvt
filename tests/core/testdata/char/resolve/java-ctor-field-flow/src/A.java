import java.security.MessageDigest;

class A {
    String alg;
    A() {
        alg = "MD5";
    }
    void run() throws Exception {
        MessageDigest.getInstance(alg);
    }
}

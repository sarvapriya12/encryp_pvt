import java.security.MessageDigest;
class A {
    String alg;
    void init() { String alg = "MD5"; }
    void run() throws Exception { MessageDigest.getInstance(alg); }
}

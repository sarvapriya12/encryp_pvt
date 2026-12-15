import java.security.MessageDigest;
class A {
    void inner(String y) throws Exception { MessageDigest.getInstance(y); }
    void run() throws Exception { this.inner("MD5"); }
}

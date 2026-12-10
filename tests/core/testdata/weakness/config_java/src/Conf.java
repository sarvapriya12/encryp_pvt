import java.security.MessageDigest;

public class Conf {
    byte[] d(byte[] x) throws Exception {
        MessageDigest md = MessageDigest.getInstance(System.getProperty("digest.algorithm"));
        return md.digest(x);
    }
}

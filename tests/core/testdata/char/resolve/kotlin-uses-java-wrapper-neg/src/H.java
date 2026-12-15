import java.security.MessageDigest;
public class H {
    public static void digest(String alg) throws Exception { MessageDigest.getInstance(alg); }
}

// Fixture for the signals tests: nothing here is a candidate. Never compiled or run.
package fx;

import javax.net.ssl.SSLContext;
import java.security.SecureRandom;
import java.util.function.BiPredicate;

public class Negative {
    // Docs: http://commented.corp.net/a and ftp://commented.corp.net/b
    /** Javadoc: telnet://box.corp.net and TLSv1 and (h, s) -> true */
    static final String SECURE = "https://api.corp.net/v1";
    static final String LOCAL = "http://localhost:8080/x";
    static final String NS = "http://java.sun.com/xml/ns/javaee";
    static final String DOCS = "http://example.com/x";
    static final String LDAPS = "ldaps://dir.corp.net:636";

    SSLContext modern() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    BiPredicate<String, String> same() {
        return (a, b) -> true;
    }

    byte[] goodToken() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return b;
    }

    int dice() {
        return new java.util.Random().nextInt(6);
    }
}

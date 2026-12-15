import java.security.MessageDigest
object A {
    def f(x: String): Unit = {
        val t = """MessageDigest.getInstance("MD5")"""
        val s = s"$x MessageDigest.getInstance(\"MD5\")"
    }
}

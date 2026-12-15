import java.security.MessageDigest
object A {
    def f(x: String): Unit = {
        val t = """hello"""
        val r = raw"a\nb"
        val s = s"$x ${MessageDigest.getInstance("MD5")}"
    }
}

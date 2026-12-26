import java.security.MessageDigest
fun f(x: String) {
    val t = """MessageDigest.getInstance("MD5")"""
    val s = "$x MessageDigest.getInstance(\"MD5\")"
}

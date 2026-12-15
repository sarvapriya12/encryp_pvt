import java.security.MessageDigest
fun f(x: String) {
    val t = """hello"""
    val s = "$x ${MessageDigest.getInstance("MD5")}"
}

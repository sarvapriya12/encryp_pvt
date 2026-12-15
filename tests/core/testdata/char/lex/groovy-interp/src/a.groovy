import java.security.MessageDigest
def f(String x) {
    def t = """hello"""
    def s = "$x ${MessageDigest.getInstance("MD5")}"
}

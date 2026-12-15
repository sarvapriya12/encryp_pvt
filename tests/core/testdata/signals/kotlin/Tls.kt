import javax.net.ssl.HttpsURLConnection
fun f() {
    HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
    HttpsURLConnection.setDefaultHostnameVerifier { host, _ -> host == "example.com" }
}

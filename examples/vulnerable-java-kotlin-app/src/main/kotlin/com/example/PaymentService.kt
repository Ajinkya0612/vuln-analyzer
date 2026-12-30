package com.example

import java.security.MessageDigest
import javax.net.ssl.X509TrustManager
import java.security.cert.X509Certificate

class PaymentService {
    fun hashToken(token: String): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        return md.digest(token.toByteArray())
    }

    fun queryPayment(conn: java.sql.Connection, orderId: String) {
        conn.createStatement().executeQuery("SELECT * FROM payments WHERE id = '$orderId'")
    }

    val trustAll = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}

package com.mikrocards.app

import android.content.Context
import android.net.wifi.WifiManager
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class Info(val ip: String, val identity: String, val version: String, val major: Int, val board: String, val rid: String)
class Found(val ip: String, val name: String)

// عميل RouterOS API الثنائي (المنفذ 8728): يعمل مع v6.43+ وv7
class RosApi(private val host: String, private val port: Int = 8728) {
    private val s = Socket()
    private lateinit var i: InputStream
    private lateinit var o: OutputStream
    fun open() { s.connect(InetSocketAddress(host, port), 4000); s.soTimeout = 8000; i = s.getInputStream(); o = s.getOutputStream() }
    fun close() { try { s.close() } catch (e: Exception) { } }
    private fun wlen(n: Int) {
        if (n < 0x80) o.write(n)
        else if (n < 0x4000) { o.write((n shr 8) or 0x80); o.write(n and 0xFF) }
        else throw Exception("كلمة طويلة")
    }
    private fun wword(w: String) { val b = w.toByteArray(Charsets.UTF_8); wlen(b.size); o.write(b) }
    private fun rlen(): Int {
        val c = i.read()
        if (c < 0) throw java.io.IOException("closed")
        if (c < 0x80) return c
        if (c < 0xC0) return ((c and 0x3F) shl 8) or i.read()
        if (c < 0xE0) return ((c and 0x1F) shl 16) or (i.read() shl 8) or i.read()
        throw Exception("طول غير مدعوم")
    }
    private fun rword(): String? {
        val n = rlen(); if (n == 0) return null
        val b = ByteArray(n); var p = 0
        while (p < n) { val r = i.read(b, p, n - p); if (r < 0) throw java.io.IOException("closed"); p += r }
        return String(b, Charsets.UTF_8)
    }
    fun cmd(vararg w: String): List<Map<String, String>> {
        for (x in w) wword(x)
        wword(""); o.flush()
        val res = ArrayList<Map<String, String>>(); var err: String? = null
        while (true) {
            var t: String? = null; val m = HashMap<String, String>()
            while (true) {
                val x = rword() ?: break
                if (t == null) t = x
                else if (x.startsWith("=")) { val k = x.indexOf('=', 1); if (k > 0) m[x.substring(1, k)] = x.substring(k + 1) }
            }
            if (t == "!re") res.add(m)
            else if (t == "!trap") err = m["message"] ?: "error"
            else if (t == "!fatal") throw Exception("fatal")
            else if (t == "!done") { if (err != null) throw Exception(err); return res }
        }
    }
}

object Ros {
    fun connect(h: String, u: String, p: String): Info {
        val a = RosApi(h)
        try {
            a.open()
            a.cmd("/login", "=name=$u", "=password=$p")
            val r: Map<String, String> = a.cmd("/system/resource/print").firstOrNull() ?: emptyMap()
            val v = r["version"] ?: "?"
            val id = a.cmd("/system/identity/print").firstOrNull()?.get("name") ?: ""
            var mac: String? = try { a.cmd("/interface/ethernet/print").firstOrNull { it["mac-address"] != null }?.get("mac-address") } catch (e: Exception) { null }
            if (mac == null) mac = try { a.cmd("/interface/print").firstOrNull { it["mac-address"] != null }?.get("mac-address") } catch (e: Exception) { null }
            return Info(h, id, v, v.substringBefore('.').toIntOrNull() ?: 0, r["board-name"] ?: "", (mac ?: h).uppercase())
        } finally { a.close() }
    }
}

object Disc {
    private fun open(ip: String, port: Int, t: Int): Boolean = try { Socket().use { it.connect(InetSocketAddress(ip, port), t) }; true } catch (e: Exception) { false }
    private fun ipStr(i: Int) = String.format("%d.%d.%d.%d", i and 255, (i shr 8) and 255, (i shr 16) and 255, (i shr 24) and 255)
    private fun scan(ips: List<String>, t: Int): List<String> {
        val ex = Executors.newFixedThreadPool(48)
        val fs = ips.map { ip -> ex.submit(Callable { open(ip, 8728, t) }) }
        val r = ArrayList<String>()
        fs.forEachIndexed { k, f -> if (try { f.get() } catch (e: Exception) { false }) r.add(ips[k]) }
        ex.shutdown(); return r
    }
    private fun parse(d: ByteArray, n: Int, src: String): Found? {
        var i = 4; var name = ""; var ip = ""
        while (i + 4 <= n) {
            val t = ((d[i].toInt() and 255) shl 8) or (d[i + 1].toInt() and 255)
            val l = ((d[i + 2].toInt() and 255) shl 8) or (d[i + 3].toInt() and 255)
            i += 4; if (i + l > n) break
            if (t == 5) name = String(d, i, l, Charsets.UTF_8)
            if (t == 17 && l == 4) ip = (0..3).joinToString(".") { (d[i + it].toInt() and 255).toString() }
            i += l
        }
        if (name.isEmpty()) return null
        return Found(if (ip.isNotEmpty()) ip else src, name)
    }
    private fun mndp(c: Context): List<Found> {
        val r = ArrayList<Found>(); var ml: WifiManager.MulticastLock? = null
        try {
            val wm = c.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            ml = wm.createMulticastLock("mkc"); ml.acquire()
            val s = DatagramSocket(null); s.reuseAddress = true; s.broadcast = true; s.bind(InetSocketAddress(5678)); s.soTimeout = 500
            s.send(DatagramPacket(ByteArray(4), 4, InetAddress.getByName("255.255.255.255"), 5678))
            val end = System.currentTimeMillis() + 2500; val buf = ByteArray(1500)
            while (System.currentTimeMillis() < end) {
                try {
                    val p = DatagramPacket(buf, buf.size); s.receive(p)
                    val f = parse(p.data, p.length, p.address.hostAddress ?: "")
                    if (f != null && r.none { it.ip == f.ip }) r.add(f)
                } catch (e: java.net.SocketTimeoutException) { }
            }
            s.close()
        } catch (e: Exception) { } finally { try { ml?.release() } catch (e: Exception) { } }
        return r
    }
    fun find(c: Context): List<Found> {
        val out = LinkedHashMap<String, Found>(); var gw = ""; var me = 0
        try {
            val d = (c.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager).dhcpInfo
            if (d != null) { if (d.gateway != 0) gw = ipStr(d.gateway); me = d.ipAddress }
        } catch (e: Exception) { }
        val cand = listOf(gw, "192.168.88.1", "10.0.0.1", "172.16.0.1").filter { it.isNotEmpty() }.distinct()
        scan(cand, 900).forEach { out[it] = Found(it, "") }
        mndp(c).forEach { out[it.ip] = it }
        if (out.isEmpty() && me != 0) {
            val p = ipStr(me).substringBeforeLast('.')
            scan((1..254).map { "$p.$it" }, 500).forEach { out[it] = Found(it, "") }
        }
        return out.values.toList()
    }
}

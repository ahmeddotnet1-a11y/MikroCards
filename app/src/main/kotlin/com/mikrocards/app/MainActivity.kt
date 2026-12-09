package com.mikrocards.app

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.widget.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object Cfg {
    const val NAME = "كروت المايكروتك"
    const val WA = "0112183640"      // رقم واتساب البائع
    const val CC = "249"             // مفتاح السودان
    const val REVOKE_URL = ""        // رابط ملف revocations.json (اتركه فارغاً لتعطيل الفحص عن بعد)
    const val FEE = "الاشتراك سنوي لكل راوتر. أرسل كود جهازك عبر واتساب لمعرفة الرسوم ومدة الترخيص وتفعيله."
}

object Store {
    private fun sp(c: Context) = c.getSharedPreferences("mkc", 0)
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null)
        val ex = ks.getKey("mkc", null)
        if (ex is SecretKey) return ex
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(KeyGenParameterSpec.Builder("mkc", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return g.generateKey()
    }
    fun put(c: Context, k: String, v: String) {
        val ci = Cipher.getInstance("AES/GCM/NoPadding"); ci.init(Cipher.ENCRYPT_MODE, key())
        val e = ci.doFinal(v.toByteArray())
        sp(c).edit().putString(k, Base64.encodeToString(ci.iv + e, Base64.NO_WRAP)).apply()
    }
    fun get(c: Context, k: String): String? {
        return try {
            val raw = sp(c).getString(k, null) ?: return null
            val d = Base64.decode(raw, Base64.NO_WRAP)
            val ci = Cipher.getInstance("AES/GCM/NoPadding")
            ci.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, d.copyOfRange(0, 12)))
            String(ci.doFinal(d, 12, d.size - 12))
        } catch (e: Exception) { null }
    }
}

class Lic(val id: String, val dev: String, val rtr: String, val name: String, val exp: Long, val raw: String)

object Lm {
    fun code(c: Context): String {
        val a = Settings.Secure.getString(c.contentResolver, Settings.Secure.ANDROID_ID) ?: "0"
        val h = MessageDigest.getInstance("SHA-256").digest("MKC|$a".toByteArray())
            .joinToString("") { "%02X".format(it) }.take(16)
        return h.chunked(4).joinToString("-")
    }
    private fun b64(s: String) = Base64.decode(s, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    private fun der(s: ByteArray): ByteArray {
        fun e(b: ByteArray): ByteArray {
            var i = 0
            while (i < b.size - 1 && b[i].toInt() == 0) i++
            var v = b.copyOfRange(i, b.size)
            if ((v[0].toInt() and 0x80) != 0) v = byteArrayOf(0) + v
            return byteArrayOf(2, v.size.toByte()) + v
        }
        val body = e(s.copyOfRange(0, 32)) + e(s.copyOfRange(32, 64))
        return byteArrayOf(0x30, body.size.toByte()) + body
    }
    fun parse(c: Context, key: String): Lic {
        val p = key.trim().split(".")
        if (p.size != 3 || p[0] != "MKC1") throw Exception("صيغة الكود غير صحيحة")
        val pub = c.assets.open("public_key.txt").bufferedReader().readText().filter { !it.isWhitespace() }
        if (pub.isEmpty()) throw Exception("مفتاح التحقق غير مضبوط في التطبيق")
        val body = try { b64(p[1]) } catch (e: Exception) { throw Exception("صيغة الكود غير صحيحة") }
        val sig = try { b64(p[2]) } catch (e: Exception) { throw Exception("صيغة الكود غير صحيحة") }
        if (sig.size != 64) throw Exception("توقيع غير صحيح")
        val ok = try {
            val s = Signature.getInstance("SHA256withECDSA")
            s.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.decode(pub, Base64.DEFAULT))))
            s.update(body); s.verify(der(sig))
        } catch (e: Exception) { false }
        if (!ok) throw Exception("الكود غير صالح أو غير صادر من البائع")
        val j = JSONObject(String(body))
        return Lic(j.getString("i"), j.getString("d"), j.getString("r"), j.optString("n"), j.getLong("e"), key.trim())
    }
    private fun seen(c: Context) = Store.get(c, "seen")?.toLongOrNull() ?: 0L
    fun now(c: Context) = maxOf(System.currentTimeMillis(), seen(c))
    fun tampered(c: Context) = System.currentTimeMillis() < seen(c) - 86400000L
    fun touch(c: Context) { if (!tampered(c) && System.currentTimeMillis() > seen(c)) Store.put(c, "seen", System.currentTimeMillis().toString()) }
    private fun remote(c: Context): JSONObject = try { JSONObject(Store.get(c, "rem") ?: "{}") } catch (e: Exception) { JSONObject() }
    fun refresh(c: Context) {
        if (Cfg.REVOKE_URL.isEmpty()) return
        try {
            val u = URL(Cfg.REVOKE_URL).openConnection() as HttpURLConnection
            u.connectTimeout = 8000; u.readTimeout = 8000
            val t = u.inputStream.bufferedReader().readText(); JSONObject(t); Store.put(c, "rem", t)
            val d = u.getHeaderFieldDate("Date", 0L)
            if (d > seen(c)) Store.put(c, "seen", d.toString())
        } catch (e: Exception) { }
    }
    fun status(c: Context, l: Lic): String {
        val r = remote(c); val q = "\"" + l.id + "\""
        if (r.optJSONArray("revoked")?.toString()?.contains(q) == true) return "ملغى"
        if (r.optJSONArray("suspended")?.toString()?.contains(q) == true) return "موقوف"
        return if (l.exp * 1000 < now(c)) "منتهي" else "فعّال"
    }
    fun list(c: Context): List<Lic> {
        val a = try { JSONArray(Store.get(c, "lic") ?: "[]") } catch (e: Exception) { JSONArray() }
        return (0 until a.length()).mapNotNull { try { parse(c, a.getString(it)) } catch (e: Exception) { null } }
    }
    fun active(c: Context) = !tampered(c) && list(c).any { status(c, it) == "فعّال" }
    fun routerOk(c: Context, rid: String) = !tampered(c) && list(c).any { status(c, it) == "فعّال" && (it.rtr == "*" || it.rtr.equals(rid, true)) }
    fun add(c: Context, key: String): Lic {
        val l = parse(c, key)
        if (l.dev != code(c).replace("-", "")) throw Exception("هذا الكود صادر لجهاز آخر")
        if (tampered(c)) throw Exception("تم اكتشاف تغيير في ساعة الجهاز")
        val st = status(c, l)
        if (st != "فعّال") throw Exception("الكود $st")
        val a = JSONArray()
        list(c).filter { it.id != l.id && it.rtr != l.rtr }.forEach { a.put(it.raw) }
        a.put(l.raw); Store.put(c, "lic", a.toString())
        return l
    }
}

class MainActivity : Activity() {
    private val green = Color.parseColor("#145c45")
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun tv(t: String, s: Float = 14f, b: Boolean = false, col: Int = Color.parseColor("#203129")): TextView {
        val x = TextView(this); x.text = t; x.textSize = s; x.setTextColor(col)
        if (b) x.setTypeface(null, Typeface.BOLD)
        x.setPadding(0, dp(4), 0, dp(4)); return x
    }
    private fun btn(t: String, bg: Int, f: () -> Unit): Button {
        val x = Button(this); x.text = t; x.setTextColor(Color.WHITE)
        val g = GradientDrawable(); g.setColor(bg); g.cornerRadius = dp(10).toFloat(); x.background = g
        x.setOnClickListener { f() }; return x
    }
    private fun card(): LinearLayout {
        val x = LinearLayout(this); x.orientation = LinearLayout.VERTICAL; x.setPadding(dp(14), dp(12), dp(14), dp(12))
        val g = GradientDrawable(); g.setColor(Color.WHITE); g.cornerRadius = dp(12).toFloat(); g.setStroke(1, Color.parseColor("#e0e8e3")); x.background = g
        val lp = LinearLayout.LayoutParams(-1, -2); lp.setMargins(0, dp(6), 0, dp(6)); x.layoutParams = lp; return x
    }
    private fun copy(t: String) {
        (getSystemService(CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("c", t))
        Toast.makeText(this, "تم النسخ", Toast.LENGTH_SHORT).show()
    }
    private fun clip(): String {
        val p = (getSystemService(CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
        return if (p != null && p.itemCount > 0) p.getItemAt(0).text?.toString() ?: "" else ""
    }
    private fun wa(dc: String, rid: String = "") {
        val n = Cfg.CC + Cfg.WA.filter { it.isDigit() }.trimStart('0')
        val m = "السلام عليكم، أرغب في تفعيل تطبيق ${Cfg.NAME}.\nكود الجهاز: $dc${if (rid.isNotEmpty()) "\nمعرّف الراوتر: $rid" else ""}\nأرجو إرسال كود التفعيل وإبلاغي بالرسوم."
        try { startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://wa.me/$n?text=" + URLEncoder.encode(m, "UTF-8")))) }
        catch (e: Exception) { Toast.makeText(this, "تعذّر فتح واتساب", Toast.LENGTH_SHORT).show() }
    }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b); Lm.touch(this); show()
        val was = Lm.active(this)
        Thread { Lm.refresh(this); runOnUiThread { Lm.touch(this); if (Lm.active(this) != was) show() } }.start()
    }

    private fun show() {
        val root = LinearLayout(this); root.orientation = LinearLayout.VERTICAL
        root.setPadding(dp(16), dp(16), dp(16), dp(24)); root.layoutDirection = View.LAYOUT_DIRECTION_RTL
        val sv = ScrollView(this); sv.setBackgroundColor(Color.parseColor("#f3f6f4")); sv.addView(root)
        root.addView(tv(Cfg.NAME, 24f, true, green))
        if (Lm.tampered(this)) root.addView(tv("تم اكتشاف تغيير في ساعة الجهاز. أعد ضبط الوقت الصحيح واتصل بالإنترنت.", 14f, true, Color.RED))
        if (Lm.active(this)) home(root) else activation(root)
        setContentView(sv)
    }

    private fun form(root: LinearLayout) {
        val c = card()
        val et = EditText(this); et.hint = "الصق كود التفعيل هنا"; et.minLines = 3; et.gravity = Gravity.TOP
        et.textDirection = View.TEXT_DIRECTION_LTR
        val msg = tv("", 13f, true, Color.RED)
        c.addView(et)
        c.addView(btn("لصق من الحافظة", Color.parseColor("#6b7d73")) { et.setText(clip()) })
        c.addView(btn("تحقق وتفعيل", green) {
            try { Lm.add(this, et.text.toString()); Lm.touch(this); show() }
            catch (e: Exception) { msg.text = e.message ?: "خطأ" }
        })
        c.addView(msg); root.addView(c)
    }

    private fun activation(root: LinearLayout) {
        val dc = Lm.code(this)
        root.addView(tv("التطبيق غير مفعّل. أرسل كود جهازك للبائع للحصول على كود التفعيل.", 15f))
        val c1 = card(); c1.addView(tv("كود الجهاز", 12f)); c1.addView(tv(dc, 22f, true, green))
        c1.addView(btn("نسخ الكود", green) { copy(dc) }); root.addView(c1)
        val c2 = card(); c2.addView(tv(Cfg.FEE, 14f))
        c2.addView(btn("إرسال عبر واتساب", Color.parseColor("#25D366")) { wa(dc) }); root.addView(c2)
        form(root)
    }

    private fun home(root: LinearLayout) {
        root.addView(tv("الترخيص فعّال ✓", 16f, true, green))
        val f = SimpleDateFormat("yyyy/MM/dd", Locale.US)
        for (l in Lm.list(this)) {
            val c = card()
            c.addView(tv(if (l.rtr == "*") "ترخيص عام للجهاز" else "راوتر: " + l.rtr, 14f, true))
            if (l.name.isNotEmpty()) c.addView(tv(l.name, 13f))
            c.addView(tv("ينتهي: " + f.format(Date(l.exp * 1000)) + "  —  " + Lm.status(this, l), 13f))
            root.addView(c)
        }
        val more = LinearLayout(this); more.orientation = LinearLayout.VERTICAL; more.visibility = View.GONE; form(more)
        root.addView(btn("إضافة ترخيص لراوتر آخر", green) { more.visibility = View.VISIBLE }); root.addView(more)
        routerSection(root)
    }

    private fun friendly(e: Exception): String {
        val m = (e.message ?: "").lowercase()
        return when {
            "invalid user" in m || "cannot log in" in m -> "اسم المستخدم أو كلمة المرور غير صحيحة"
            e is java.net.ConnectException && "refused" in m -> "خدمة API غير مفعّلة في الراوتر (المنفذ 8728)"
            e is java.net.SocketTimeoutException || e is java.net.ConnectException || e is java.net.NoRouteToHostException || e is java.net.UnknownHostException ->
                "تعذّر الوصول للراوتر. تأكد أن الجوال متصل بواي فاي الراوتر ومن صحة العنوان"
            else -> "تعذّر الاتصال: " + (e.message ?: "")
        }
    }

    private fun showRouter(res: LinearLayout, info: Info) {
        res.removeAllViews()
        val ok = Lm.routerOk(this, info.rid)
        val k = card()
        k.addView(tv(if (ok) "تم الاتصال والراوتر مرخّص ✓" else "تم الاتصال، لكن الراوتر غير مرخّص", 15f, true, if (ok) green else Color.RED))
        k.addView(tv("الاسم: ${info.identity}\nإصدار RouterOS: ${info.version} (v${info.major})\nالموديل: ${info.board}\nمعرّف الراوتر: ${info.rid}", 13f))
        if (!ok) {
            k.addView(btn("نسخ معرّف الراوتر", green) { copy(info.rid) })
            k.addView(btn("طلب ترخيص عبر واتساب", Color.parseColor("#25D366")) { wa(Lm.code(this), info.rid) })
        } else k.addView(tv("جاهز للمرحلة التالية: إعداد الهوتسبوت وتوليد الكروت.", 13f))
        res.addView(k)
    }

    private fun routerSection(root: LinearLayout) {
        val c = card(); c.addView(tv("الاتصال بالراوتر", 16f, true, green))
        val saved = (Store.get(this, "cred") ?: "").split("\n")
        val ip = EditText(this); ip.hint = "عنوان الراوتر (يُكتشف تلقائياً)"; ip.textDirection = View.TEXT_DIRECTION_LTR
        val user = EditText(this); user.hint = "اسم المستخدم"; user.textDirection = View.TEXT_DIRECTION_LTR
        val pass = EditText(this); pass.hint = "كلمة المرور"; pass.textDirection = View.TEXT_DIRECTION_LTR
        pass.inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        if (saved.size >= 3) { ip.setText(saved[0]); user.setText(saved[1]); pass.setText(saved[2]) } else user.setText("admin")
        val out = tv("", 13f, true, Color.parseColor("#8a5a00"))
        val res = LinearLayout(this); res.orientation = LinearLayout.VERTICAL
        c.addView(btn("اكتشاف الراوتر تلقائياً", Color.parseColor("#6b7d73")) {
            out.text = "جارٍ البحث عن الراوتر..."
            Thread {
                val f = Disc.find(this)
                runOnUiThread {
                    if (f.isEmpty()) out.text = "لم يتم العثور على راوتر مايكروتك. تأكد أن الجوال متصل بواي فاي الراوتر، أو أدخل العنوان يدوياً."
                    else { ip.setText(f[0].ip); out.text = "تم العثور على: " + f.joinToString("، ") { it.ip + (if (it.name.isNotEmpty()) " (" + it.name + ")" else "") } }
                }
            }.start()
        })
        c.addView(ip); c.addView(user); c.addView(pass)
        c.addView(btn("اتصال", green) {
            val h = ip.text.toString().trim(); val u = user.text.toString().trim(); val p = pass.text.toString()
            if (h.isEmpty() || u.isEmpty()) out.text = "أدخل عنوان الراوتر واسم المستخدم"
            else {
                out.text = "جارٍ الاتصال..."
                Thread {
                    try {
                        val info = Ros.connect(h, u, p)
                        Store.put(this, "cred", h + "\n" + u + "\n" + p)
                        runOnUiThread { out.text = ""; showRouter(res, info) }
                    } catch (e: Exception) { runOnUiThread { res.removeAllViews(); out.text = friendly(e) } }
                }.start()
            }
        })
        c.addView(out); root.addView(c); root.addView(res)
    }
}

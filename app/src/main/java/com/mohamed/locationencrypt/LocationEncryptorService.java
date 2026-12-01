package com.mohamed.locationencrypt;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.location.Location;
import android.os.Build;
import android.os.IBinder;
import android.os.Looper;

import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;

import com.google.android.gms.location.FusedLocationProviderClient;
import com.google.android.gms.location.LocationCallback;
import com.google.android.gms.location.LocationRequest;
import com.google.android.gms.location.LocationResult;
import com.google.android.gms.location.LocationServices;
import com.google.android.gms.location.Priority;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class LocationEncryptorService extends Service {

    // ─── ثوابت ────────────────────────────────────────────────────────────────
    private static final String CHANNEL_ID   = "loc_enc_channel";
    private static final int    NOTIF_ID     = 1;
    private static final int    LAYERS       = 30;

    // 30 مفتاح مختلف — كل طبقة مفتاحها الخاص
    private static final String[] LAYER_KEYS = {
        "K01_Alpha_7f3a9b2c", "K02_Beta__1e8d4f6a", "K03_Gamma_9c2b5e3d",
        "K04_Delta_3a7f1c8b", "K05_Eps___6d4e9a2f", "K06_Zeta__2b8c3f7e",
        "K07_Eta___5f1a4d9c", "K08_Theta_8e3b6f2a", "K09_Iota__4c9d1e7b",
        "K10_Kappa_7a2f5c3e", "K11_Lmbd_1b6e8d4f", "K12_Mu___9c3a7f2b",
        "K13_Nu___4f8b1e6d", "K14_Xi___2e5c9a3f", "K15_Omi__7b1d4f8c",
        "K16_Pi___3f6a2b9e", "K17_Rho__8d4c7e1a", "K18_Sigm_5a9f3b6c",
        "K19_Tau__1c7e4d2f", "K20_Ups__6b3a8f5e", "K21_Phi__4e1c9b7d",
        "K22_Chi__9a5f2e3c", "K23_Psi__2d8b6a1f", "K24_Omg__7c4e1b9a",
        "K25_AA___3b6f8d5c", "K26_BB___1e9a4c7f", "K27_CC___8f2b5e3d",
        "K28_DD___5c7a1f4b", "K29_EE___4a3d9c6e", "K30_FF___6e8b2f1a"
    };

    // ─── Callback للـ UI ──────────────────────────────────────────────────────
    public interface EncryptionCallback {
        void onEncrypted(int layer, String result);
    }
    private static EncryptionCallback sCallback;
    public static void setCallback(EncryptionCallback cb) { sCallback = cb; }

    // ─── متغيرات ──────────────────────────────────────────────────────────────
    private FusedLocationProviderClient fusedClient;
    private LocationCallback            locationCallback;

    // ─── دورة الحياة ──────────────────────────────────────────────────────────

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
        startForeground(NOTIF_ID, buildNotification("جاري تشفير الموقع..."));
        fusedClient = LocationServices.getFusedLocationProviderClient(this);
        startLocationUpdates();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY; // يعيد تشغيل نفسه لو اتقتل
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        if (fusedClient != null && locationCallback != null)
            fusedClient.removeLocationUpdates(locationCallback);
        // الإشعار يختفي تلقائياً مع stopForeground
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) { return null; }

    // ─── الموقع ───────────────────────────────────────────────────────────────

    private void startLocationUpdates() {
        LocationRequest req = new LocationRequest.Builder(
                Priority.PRIORITY_HIGH_ACCURACY, 5000L)
                .setMinUpdateIntervalMillis(3000L)
                .build();

        locationCallback = new LocationCallback() {
            @Override
            public void onLocationResult(@androidx.annotation.NonNull LocationResult result) {
                Location loc = result.getLastLocation();
                if (loc == null) return;

                String raw = loc.getLatitude() + "," + loc.getLongitude()
                           + "," + loc.getAltitude()
                           + "," + System.currentTimeMillis();

                try {
                    String encrypted = encryptThirtyLayers(raw);
                    String preview   = encrypted.length() > 40
                            ? encrypted.substring(0, 40) + "…"
                            : encrypted;

                    updateNotification("🔐 30 طبقة | " + preview);
                    if (sCallback != null) sCallback.onEncrypted(LAYERS, encrypted);

                } catch (Exception e) {
                    updateNotification("خطأ في التشفير: " + e.getMessage());
                }
            }
        };

        try {
            fusedClient.requestLocationUpdates(req, locationCallback, Looper.getMainLooper());
        } catch (SecurityException e) {
            updateNotification("لا توجد صلاحية موقع");
        }
    }

    // ─── 30 طبقة تشفير ────────────────────────────────────────────────────────
    //
    // الطبقات:
    //  1-10  → AES-256-GCM   (authenticated encryption)
    // 11-20  → AES-256-CBC   (classic block cipher)
    // 21-25  → XOR + SHA-256 key derivation
    // 26-28  → HMAC-SHA256 wrapping
    // 29     → Base64 URL-safe double encode
    // 30     → Reverse + hex encode

    private String encryptThirtyLayers(String data) throws Exception {
        byte[] current = data.getBytes(StandardCharsets.UTF_8);

        // طبقات 1-10: AES-GCM
        for (int i = 0; i < 10; i++) {
            current = aesGcmEncrypt(current, LAYER_KEYS[i]);
        }

        // طبقات 11-20: AES-CBC
        for (int i = 10; i < 20; i++) {
            current = aesCbcEncrypt(current, LAYER_KEYS[i]);
        }

        // طبقات 21-25: XOR مع مفتاح مشتق
        for (int i = 20; i < 25; i++) {
            current = xorLayer(current, LAYER_KEYS[i]);
        }

        // طبقات 26-28: HMAC wrapping
        for (int i = 25; i < 28; i++) {
            current = hmacWrap(current, LAYER_KEYS[i]);
        }

        // طبقة 29: Base64 مزدوج
        String b64 = encodeBase64(current);
        b64 = encodeBase64(b64.getBytes(StandardCharsets.UTF_8));
        current = b64.getBytes(StandardCharsets.UTF_8);

        // طبقة 30: عكس + hex
        return reverseHex(current);
    }

    // ─── AES-GCM ──────────────────────────────────────────────────────────────

    private byte[] aesGcmEncrypt(byte[] data, String keyStr) throws Exception {
        SecretKey key = deriveKey(keyStr, "GCM");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));

        byte[] enc = cipher.doFinal(data);

        // دمج IV + ciphertext
        byte[] out = new byte[12 + enc.length];
        System.arraycopy(iv,  0, out, 0,  12);
        System.arraycopy(enc, 0, out, 12, enc.length);
        return out;
    }

    // ─── AES-CBC ──────────────────────────────────────────────────────────────

    private byte[] aesCbcEncrypt(byte[] data, String keyStr) throws Exception {
        SecretKey key = deriveKey(keyStr, "CBC");
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");

        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

        byte[] enc = cipher.doFinal(data);

        byte[] out = new byte[16 + enc.length];
        System.arraycopy(iv,  0, out, 0,  16);
        System.arraycopy(enc, 0, out, 16, enc.length);
        return out;
    }

    // ─── XOR Layer ────────────────────────────────────────────────────────────

    private byte[] xorLayer(byte[] data, String keyStr) throws Exception {
        byte[] keyBytes = sha256(keyStr.getBytes(StandardCharsets.UTF_8));
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++)
            out[i] = (byte) (data[i] ^ keyBytes[i % keyBytes.length]);
        return out;
    }

    // ─── HMAC Wrap ────────────────────────────────────────────────────────────

    private byte[] hmacWrap(byte[] data, String keyStr) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(
                sha256(keyStr.getBytes(StandardCharsets.UTF_8)), "HmacSHA256"));
        byte[] hmac = mac.doFinal(data);

        // ألحق الـ HMAC قبل البيانات
        byte[] out = new byte[hmac.length + data.length];
        System.arraycopy(hmac, 0, out, 0,            hmac.length);
        System.arraycopy(data, 0, out, hmac.length,  data.length);
        return out;
    }

    // ─── Reverse + Hex ────────────────────────────────────────────────────────

    private String reverseHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (byte b : data)
            sb.append(String.format("%02x", b));
        return sb.reverse().toString();
    }

    // ─── Helpers ──────────────────────────────────────────────────────────────

    private SecretKey deriveKey(String keyStr, String salt) throws Exception {
        byte[] raw = sha256((keyStr + salt).getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(raw, "AES"); // 256-bit
    }

    private byte[] sha256(byte[] input) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }

    private String encodeBase64(byte[] data) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
        return android.util.Base64.encodeToString(data, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP);
    }

    // ─── الإشعار الدائم ───────────────────────────────────────────────────────

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "تشفير الموقع",
                    NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("إشعار دائم عند تشغيل خدمة تشفير الموقع");
            ch.setShowBadge(false);
            getSystemService(NotificationManager.class).createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String text) {
        PendingIntent pi = PendingIntent.getActivity(
                this, 0,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_IMMUTABLE);

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setContentTitle("🔐 مشفر الموقع — يعمل")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_menu_mylocation)
                .setContentIntent(pi)
                .setOngoing(true)          // لا يمكن سحبه
                .setSilent(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
    }
}
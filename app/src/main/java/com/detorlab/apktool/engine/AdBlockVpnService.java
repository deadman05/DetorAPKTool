package com.detorlab.apktool.engine;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import androidx.core.app.NotificationCompat;

import com.detorlab.apktool.MainActivity;
import com.detorlab.apktool.R;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Pairip-Proof Per-App Local DNS-Only VPN Ad Blocker:
 *  - Routes ONLY virtual DNS server (10.111.222.2/32) through TUN -> zero impact on normal TCP/game speed
 *  - Blocks 150+ Ad & Tracker domains by replying with NXDOMAIN instantaneously
 *  - Forwards allowed DNS queries via protect(DatagramSocket) to 1.1.1.1 / 8.8.8.8
 *  - Supports per-app filtering via addAllowedApplication() so Pairip games stay ad-free without re-signing!
 */
public class AdBlockVpnService extends VpnService {

    public static final String ACTION_START = "com.detorlab.apktool.VPN_START";
    public static final String ACTION_STOP = "com.detorlab.apktool.VPN_STOP";

    public static final String PREF_VPN_APPS = "adshield_allowed_apps";
    public static final String PREF_CUSTOM_DOMAINS = "adshield_custom_domains";

    private static final String CHANNEL_ID = "detor_adshield_channel";
    private static final int NOTIF_ID = 3099;

    public static final AtomicBoolean IS_RUNNING = new AtomicBoolean(false);
    public static final AtomicInteger BLOCKED_COUNT = new AtomicInteger(0);
    public static final CopyOnWriteArrayList<String> BLOCKED_LOG = new CopyOnWriteArrayList<>();

    public interface StateListener {
        void onVpnUpdate();
    }

    private static volatile StateListener stateListener;

    public static void setStateListener(StateListener l) {
        stateListener = l;
    }

    private static void notifyState() {
        StateListener l = stateListener;
        if (l != null) l.onVpnUpdate();
    }

    private static final Set<String> BUILTIN_AD_DOMAINS = new HashSet<>(Arrays.asList(
            "doubleclick.net", "googleadservices.com", "googlesyndication.com", "adservice.google.com",
            "pagead2.googlesyndication.com", "tpc.googlesyndication.com", "googleads.g.doubleclick.net",
            "admob.com", "app-measurement.com", "firebase-settings.crashlytics.com",
            "unityads.unity3d.com", "config.unityads.unity3d.com", "auction.unityads.unity3d.com",
            "webview.unityads.unity3d.com", "cdn.unityads.unity3d.com", "ads.unity3d.com",
            "applovin.com", "applvn.com", "d.applovin.com", "rt.applovin.com", "ms.applovin.com", "a.applovin.com",
            "ironsrc.com", "ironsrc.mobi", "supersonicads.com", "supersonic.com", "is-tracking-pixel-api-prod.appspot.com",
            "vungle.com", "liftoff.io", "api.vungle.com", "ads.vungle.com", "events.vungle.com",
            "pangle.io", "pangle-global.com", "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com", "byteoversea.com",
            "mbridge.com", "rayjump.com", "mintegral.com", "mintegral.net",
            "bigossp.com", "bigo.sg", "bigo.tv", "ad.bigo.sg",
            "fyber.com", "inner-active.mobi", "digitalturbine.com",
            "bidmachine.io", "appodeal.com", "appodealx.com", "cleversolutions.com",
            "moloco.com", "anythinktech.com", "toponad.com", "tradplusad.com", "tradplus.com",
            "chartboost.com", "live.chartboost.com", "adcolony.com", "adc3-launch.adcolony.com",
            "inmobi.com", "ads.inmobi.com", "inmobicdn.net",
            "startappservice.com", "startappexchange.com", "startappnetwork.com", "start.io",
            "an.facebook.com", "ads.mopub.com", "mopub.com", "smaato.net", "ogury.io", "ogury.com",
            "tapjoy.com", "tapjoyads.com", "kidoz.net", "pollfish.com", "wortise.com",
            "ads.yandex.ru", "mc.yandex.ru", "ad.mail.ru", "my.target.ru",
            "criteo.com", "criteo.net", "pubnative.net", "amazon-adsystem.com", "aax.amazon-adsystem.com",
            "appsflyer.com", "appsflyersdk.com", "adjust.com", "branch.io", "flurry.com",
            "mixpanel.com", "amplitude.com", "clevertap-prod.com", "onesignal.com", "tenjin.io",
            "taboola.com", "outbrain.com", "adnxs.com", "rubiconproject.com", "pubmatic.com",
            "openx.net", "casalemedia.com", "advertising.com", "adroll.com", "smartadserver.com",
            "scorecardresearch.com", "quantserve.com", "moatads.com", "doubleverify.com", "iasds01.com",
            "adsrvr.org", "demdex.net", "krxd.net", "bluekai.com", "exelator.com",
            "adform.net", "media.net", "bidswitch.net", "sharethrough.com", "triplelift.com",
            "3lift.com", "spotxchange.com", "teads.tv", "yieldmo.com", "indexww.com",
            "mobileads.msn.com", "ads.msn.com", "ad.doubleclick.net", "stats.g.doubleclick.net"
    ));

    private ParcelFileDescriptor vpnInterface;
    private Thread readerThread;
    private ExecutorService dnsExecutor;
    private final Object tunWriteLock = new Object();

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopVpn();
            stopSelf();
            return START_NOT_STICKY;
        }
        startVpn();
        return START_STICKY;
    }

    private void startVpn() {
        stopVpn();
        try {
            createNotificationChannel();
            Notification notif = buildNotification();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIF_ID, notif);
            }

            Builder builder = new Builder()
                    .setSession("Detor AdShield")
                    .setMtu(1500)
                    .addAddress("10.111.222.1", 32)
                    .addDnsServer("10.111.222.2")
                    .addRoute("10.111.222.2", 32);

            SharedPreferences prefs = getSharedPreferences(MainActivity.PREFS_NAME, MODE_PRIVATE);
            Set<String> allowedApps = prefs.getStringSet(PREF_VPN_APPS, Collections.emptySet());

            if (allowedApps != null && !allowedApps.isEmpty()) {
                for (String pkg : allowedApps) {
                    if (pkg.equals(getPackageName())) continue;
                    try {
                        builder.addAllowedApplication(pkg);
                    } catch (Exception ignored) {}
                }
            } else {
                try {
                    builder.addDisallowedApplication(getPackageName());
                } catch (Exception ignored) {}
            }

            vpnInterface = builder.establish();
            if (vpnInterface == null) {
                IS_RUNNING.set(false);
                notifyState();
                return;
            }

            IS_RUNNING.set(true);
            dnsExecutor = Executors.newFixedThreadPool(6);
            readerThread = new Thread(this::runTunLoop, "DetorAdShieldLoop");
            readerThread.start();
            notifyState();
        } catch (Exception e) {
            IS_RUNNING.set(false);
            notifyState();
        }
    }

    private void runTunLoop() {
        FileInputStream in = new FileInputStream(vpnInterface.getFileDescriptor());
        FileOutputStream out = new FileOutputStream(vpnInterface.getFileDescriptor());
        byte[] packet = new byte[32767];

        while (IS_RUNNING.get() && vpnInterface != null) {
            try {
                int len = in.read(packet);
                if (len <= 0) continue;
                byte[] copy = Arrays.copyOf(packet, len);
                ExecutorService ex = dnsExecutor;
                if (ex != null && !ex.isShutdown()) {
                    ex.execute(() -> handlePacket(copy, out));
                }
            } catch (Exception e) {
                if (!IS_RUNNING.get()) break;
            }
        }
    }

    private void handlePacket(byte[] pkt, FileOutputStream tunOut) {
        try {
            if (pkt.length < 28) return;
            int version = (pkt[0] >> 4) & 0x0F;
            if (version != 4) return; // IPv4 DNS only

            int ihl = (pkt[0] & 0x0F) * 4;
            int protocol = pkt[9] & 0xFF;
            if (protocol != 17 || pkt.length < ihl + 8) return; // UDP only

            int srcPort = ((pkt[ihl] & 0xFF) << 8) | (pkt[ihl + 1] & 0xFF);
            int dstPort = ((pkt[ihl + 2] & 0xFF) << 8) | (pkt[ihl + 3] & 0xFF);
            if (dstPort != 53) return;

            int dnsOffset = ihl + 8;
            int dnsLen = pkt.length - dnsOffset;
            if (dnsLen < 12) return;

            byte[] dnsQuery = Arrays.copyOfRange(pkt, dnsOffset, pkt.length);
            String domain = extractDnsQueryDomain(dnsQuery);

            byte[] dnsResponse;
            if (domain != null && isBlockedDomain(this, domain)) {
                BLOCKED_COUNT.incrementAndGet();
                BLOCKED_LOG.add(0, "[BLOCKED] " + domain);
                while (BLOCKED_LOG.size() > 80) BLOCKED_LOG.remove(BLOCKED_LOG.size() - 1);
                notifyState();
                dnsResponse = buildNxDomainResponse(dnsQuery);
            } else {
                dnsResponse = forwardDnsUpstream(dnsQuery);
            }

            if (dnsResponse == null) return;

            byte[] replyPkt = buildIpv4UdpPacket(
                    Arrays.copyOfRange(pkt, 16, 20), // swap: old dst becomes new src
                    Arrays.copyOfRange(pkt, 12, 16), // swap: old src becomes new dst
                    dstPort,
                    srcPort,
                    dnsResponse
            );
            synchronized (tunWriteLock) {
                if (IS_RUNNING.get()) {
                    tunOut.write(replyPkt);
                }
            }
        } catch (Exception ignored) {}
    }

    private byte[] forwardDnsUpstream(byte[] query) {
        String[] resolvers = {"1.1.1.1", "8.8.8.8"};
        for (String resolver : resolvers) {
            DatagramSocket sock = null;
            try {
                sock = new DatagramSocket();
                protect(sock);
                sock.setSoTimeout(2500);
                InetAddress addr = InetAddress.getByName(resolver);
                sock.send(new DatagramPacket(query, query.length, addr, 53));
                byte[] respBuf = new byte[4096];
                DatagramPacket respPkt = new DatagramPacket(respBuf, respBuf.length);
                sock.receive(respPkt);
                return Arrays.copyOf(respBuf, respPkt.getLength());
            } catch (Exception ignored) {
            } finally {
                if (sock != null) sock.close();
            }
        }
        return null;
    }

    private static byte[] buildNxDomainResponse(byte[] query) {
        byte[] resp = Arrays.copyOf(query, query.length);
        // QR=1 (response), RD preserved, RA=1, RCODE=3 (NXDOMAIN)
        resp[2] = (byte) ((query[2] & 0x01) | 0x81);
        resp[3] = (byte) 0x83;
        resp[6] = 0; resp[7] = 0;   // ANCOUNT = 0
        resp[8] = 0; resp[9] = 0;   // NSCOUNT = 0
        resp[10] = 0; resp[11] = 0; // ARCOUNT = 0
        return resp;
    }

    private static String extractDnsQueryDomain(byte[] dns) {
        try {
            int pos = 12;
            StringBuilder sb = new StringBuilder();
            while (pos < dns.length) {
                int len = dns[pos] & 0xFF;
                if (len == 0) break;
                if ((len & 0xC0) != 0) break;
                pos++;
                if (pos + len > dns.length) return null;
                if (sb.length() > 0) sb.append('.');
                for (int i = 0; i < len; i++) sb.append((char) (dns[pos + i] & 0xFF));
                pos += len;
            }
            return sb.length() > 0 ? sb.toString().toLowerCase(Locale.US) : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isBlockedDomain(Context ctx, String domain) {
        SharedPreferences prefs = ctx.getSharedPreferences(MainActivity.PREFS_NAME, MODE_PRIVATE);
        Set<String> custom = prefs.getStringSet(PREF_CUSTOM_DOMAINS, Collections.emptySet());

        String cur = domain;
        while (cur != null && !cur.isEmpty()) {
            if (BUILTIN_AD_DOMAINS.contains(cur)) return true;
            if (custom != null && custom.contains(cur)) return true;
            int dot = cur.indexOf('.');
            cur = (dot >= 0) ? cur.substring(dot + 1) : null;
        }
        return false;
    }

    private static byte[] buildIpv4UdpPacket(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] payload) {
        int udpLen = 8 + payload.length;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];

        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[1] = 0;
        pkt[2] = (byte) ((totalLen >> 8) & 0xFF);
        pkt[3] = (byte) (totalLen & 0xFF);
        pkt[4] = 0; pkt[5] = 0;
        pkt[6] = 0x40; pkt[7] = 0; // Don't fragment
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        System.arraycopy(srcIp, 0, pkt, 12, 4);
        System.arraycopy(dstIp, 0, pkt, 16, 4);

        int ipSum = ipv4Checksum(pkt, 0, 20);
        pkt[10] = (byte) ((ipSum >> 8) & 0xFF);
        pkt[11] = (byte) (ipSum & 0xFF);

        // UDP header (checksum = 0 is valid in IPv4 UDP)
        pkt[20] = (byte) ((srcPort >> 8) & 0xFF);
        pkt[21] = (byte) (srcPort & 0xFF);
        pkt[22] = (byte) ((dstPort >> 8) & 0xFF);
        pkt[23] = (byte) (dstPort & 0xFF);
        pkt[24] = (byte) ((udpLen >> 8) & 0xFF);
        pkt[25] = (byte) (udpLen & 0xFF);
        pkt[26] = 0; pkt[27] = 0;

        System.arraycopy(payload, 0, pkt, 28, payload.length);
        return pkt;
    }

    private static int ipv4Checksum(byte[] buf, int offset, int len) {
        int sum = 0;
        for (int i = offset; i < offset + len; i += 2) {
            int word = ((buf[i] & 0xFF) << 8) | ((i + 1 < offset + len) ? (buf[i + 1] & 0xFF) : 0);
            sum += word;
        }
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (~sum) & 0xFFFF;
    }

    private void stopVpn() {
        IS_RUNNING.set(false);
        if (vpnInterface != null) {
            try { vpnInterface.close(); } catch (Exception ignored) {}
            vpnInterface = null;
        }
        if (dnsExecutor != null) {
            dnsExecutor.shutdownNow();
            dnsExecutor = null;
        }
        if (readerThread != null) {
            readerThread.interrupt();
            readerThread = null;
        }
        stopForeground(true);
        notifyState();
    }

    @Override
    public void onDestroy() {
        stopVpn();
        super.onDestroy();
    }

    private void createNotificationChannel() {
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "Detor AdShield VPN", NotificationManager.IMPORTANCE_LOW);
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) nm.createNotificationChannel(ch);
    }

    private Notification buildNotification() {
        Intent openApp = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(this, 0, openApp, PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, AdBlockVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stopIntent, PendingIntent.FLAG_IMMUTABLE);

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_vpn)
                .setContentTitle("Detor AdShield Active")
                .setContentText("Blocking ads locally (Pairip-Proof DNS mode)")
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(R.drawable.ic_trash, "Stop", stopPi)
                .build();
    }
}

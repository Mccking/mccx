package com.xehn.warp;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import com.xiaohe.engine.Engine;
import com.xiaohe.engine.Engine_;
import com.xiaohe.engine.LogSink;
import com.xiaohe.engine.Protector;
import com.xiaohe.engine.TunProvider;

import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;

/**
 * Runs the upstream XEHN engine (the Go library compiled into engine.aar).
 *
 * <p>The contract mirrors the upstream app: establish a TUN, hand the descriptor
 * over with {@code setTunFD}, let the engine protect its own sockets through
 * {@link VpnService#protect}, then {@code connect(proto, "", psiphon, ipv6, mtu)}.
 * {@code Connect} returns at once and reports progress through
 * {@code statusJSON()}, so the service polls it once per second.
 */
public final class EngineService extends VpnService {

    public static final String ACTION_START = "com.xehn.warp.ENGINE_START";
    public static final String ACTION_STOP = "com.xehn.warp.ENGINE_STOP";

    public static final String EXTRA_PROTO = "proto";
    public static final String EXTRA_POLICY = "policy";
    public static final String EXTRA_DNS = "dns";
    public static final String EXTRA_IPV6 = "ipv6";
    public static final String EXTRA_MTU = "mtu";
    public static final String EXTRA_RULES = "rules";
    public static final String EXTRA_TIMEOUT = "timeout_sec";
    public static final String EXTRA_PROXY_ONLY = "proxy_only";
    public static final String EXTRA_EXIT_IDS = "exit_ids";
    public static final String EXTRA_EXIT_LABEL = "exit_label";
    public static final String EXTRA_EXIT_COUNTRY = "exit_country";

    private static final int DEFAULT_MTU = 1280;
    /** Local SOCKS5 address used by proxy-only mode (no system VPN involved). */
    public static final String SOCKS_ADDR = "127.0.0.1:1080";
    private static final String CHANNEL_ID = "mccx-tunnel";
    private static final int NOTIFICATION_ID = 1001;
    private static final long POLL_MS = 1000;

    public static volatile boolean running;
    public static volatile String state = "";
    public static volatile String lastLog = "";
    public static volatile String proto = "";
    public static volatile String endpoint = "";
    public static volatile String exitIP = "";
    public static volatile String country = "";
    public static volatile String message = "";
    public static volatile String egress = "";
    public static volatile long latencyMs = -1;
    public static volatile long upBps;
    public static volatile long downBps;
    public static volatile long upBytes;
    public static volatile long downBytes;
    public static volatile long uptimeMs;
    /** The engine decided the session is dead and wants a reconnect. */
    public static volatile boolean needRecover;
    /** True while a proxy-only (SOCKS5, no system VPN) session runs. */
    public static volatile boolean proxyOnly;
    /** Updated by the poller; a stale value means the service was killed. */
    public static volatile long lastTickAt;

    private static final ArrayDeque<String> RECENT = new ArrayDeque<String>();

    public static boolean connected() {
        return "connected".equals(state);
    }

    public static String recentLog() {
        synchronized (RECENT) {
            StringBuilder builder = new StringBuilder();
            for (String line : RECENT) {
                if (builder.length() > 0) {
                    builder.append('\n');
                }
                builder.append(line);
            }
            return builder.toString();
        }
    }

    private static void remember(String line) {
        synchronized (RECENT) {
            RECENT.addLast(line);
            while (RECENT.size() > 30) {
                RECENT.removeFirst();
            }
        }
    }

    private ParcelFileDescriptor tun;
    private Engine_ engine;
    private Thread poller;
    private volatile boolean stopped;

    // Last successful configuration: the service restarts itself from these when
    // the engine reports a dead session, so recovery works with no UI attached.
    private String cfgProto = "wg";
    private String cfgPolicy = "global";
    private String cfgDns;
    private boolean cfgIpv6;
    private int cfgMtu = DEFAULT_MTU;
    private String cfgRules;
    private String cfgExitIds;
    private String cfgExitLabel;
    private String cfgExitCountry;
    private int cfgTimeout = 5;
    private int recoverAttempts;
    private long recoverWindowStart;
    private int pollGeneration;
    private boolean cfgProxyOnly;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (action == null || ACTION_STOP.equals(action)) {
            stopTunnel();
            return START_NOT_STICKY;
        }
        String proto = intent.getStringExtra(EXTRA_PROTO);
        String policy = intent.getStringExtra(EXTRA_POLICY);
        startTunnel(proto == null || proto.isEmpty() ? "wg" : proto,
                policy == null || policy.isEmpty() ? "global" : policy,
                intent.getStringExtra(EXTRA_DNS),
                intent.getBooleanExtra(EXTRA_IPV6, false),
                intent.getIntExtra(EXTRA_MTU, DEFAULT_MTU),
                intent.getStringExtra(EXTRA_RULES),
                intent.getStringExtra(EXTRA_EXIT_IDS),
                intent.getStringExtra(EXTRA_EXIT_LABEL),
                intent.getStringExtra(EXTRA_EXIT_COUNTRY),
                intent.getIntExtra(EXTRA_TIMEOUT, 5),
                intent.getBooleanExtra(EXTRA_PROXY_ONLY, false));
        return START_NOT_STICKY;
    }

    private void startTunnel(String protoName, String policy, String dns, boolean ipv6, int mtu,
                             String rules, String exitIds, String exitLabel, String exitCountry,
                             int timeoutSec, boolean proxyOnly) {
        cfgProto = protoName;
        cfgPolicy = policy;
        cfgDns = dns;
        cfgIpv6 = ipv6;
        cfgMtu = mtu;
        cfgRules = rules;
        cfgExitIds = exitIds;
        cfgExitLabel = exitLabel;
        cfgExitCountry = exitCountry;
        cfgTimeout = timeoutSec;
        cfgProxyOnly = proxyOnly;
        EngineService.proxyOnly = proxyOnly;
        stopped = false;
        startForegroundWith(proxyOnly ? "代理模式 · " + SOCKS_ADDR : "正在连接…");
        if (engine != null || tun != null) {
            // A previous instance may still be around (service restarted).
            teardown();
        }
        try {
            File dir = new File(getFilesDir(), "engine");
            if (!dir.exists() && !dir.mkdirs()) {
                throw new IOException("无法创建引擎目录");
            }
            engine = Engine.newEngine(dir.getAbsolutePath());
            engine.setLogSink(new LogSink() {
                public void onLog(String line) {
                    lastLog = line;
                    remember(line);
                }
            });
            engine.setProtector(new Protector() {
                public boolean protect(long fd) {
                    return EngineService.this.protect((int) fd);
                }
            });
            engine.setTimeout(timeoutSec > 0 ? timeoutSec : 5);
            engine.setSocksListen(proxyOnly ? SOCKS_ADDR : "");

            boolean hasExit = exitIds != null && !exitIds.trim().isEmpty();
            if (proxyOnly) {
                engine.setVPNState(false);
                remember("仅代理模式：SOCKS5 监听 " + SOCKS_ADDR);
            } else if (hasExit) {
                // The second hop owns the system tun: the engine asks for one via
                // TunProvider once the OpenVPN handshake pushes its address.
                engine.setOpenVPNExit(exitIds.trim(), nullToEmpty(exitLabel), nullToEmpty(exitCountry));
                engine.setTunProvider(new TunProvider() {
                    public long establishTun(String address, long prefixLen, String routesCsv,
                                             String dnsCsv, long engineMtu) {
                        return establishForEngine(address, prefixLen, routesCsv, dnsCsv, engineMtu);
                    }
                });
                remember("第二跳出口：" + nullToEmpty(exitLabel) + "（" + exitIds.trim() + "）");
            } else {
                Builder builder = new Builder();
                builder.setSession("MccX");
                builder.setMtu(mtu);
                builder.addAddress("172.16.0.2", 32);
                if (ipv6) {
                    builder.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128);
                }
                applyRoutes(builder, policy, rules);
                if (ipv6) {
                    builder.addRoute("::", 0);
                }
                for (String server : resolveDns(dns)) {
                    try {
                        builder.addDnsServer(server);
                    } catch (Throwable ignored) {
                    }
                }
                applySplitApps(builder);
                builder.setBlocking(true);
                tun = builder.establish();
                if (tun == null) {
                    throw new IOException("establish() 返回 null（VPN 未授权）");
                }
                engine.setTunFD(tun.getFd());
                engine.setVPNState(true);
            }

            remember("engine: " + engine.versionString() + "，协议 " + protoName
                    + "，MTU " + mtu + (ipv6 ? "，IPv6 开" : ""));
            engine.setRules(policy, rules == null ? "" : rules);
            engine.connect(protoName, "", false, ipv6, mtu);
            running = true;
            startForegroundWith("连接中…");
            refreshCnRoutesIfStale(policy);
            startPoller(++pollGeneration);
        } catch (Throwable t) {
            lastLog = "启动失败：" + (t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage());
            remember(lastLog);
            stopTunnel();
        }
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    /**
     * Called by the engine when the second hop needs a system tun (OpenVPN
     * exit). The descriptor stays owned here; the engine only borrows the number.
     */
    private long establishForEngine(String address, long prefixLen, String routesCsv,
                                    String dnsCsv, long engineMtu) {
        try {
            Builder builder = new Builder();
            builder.setSession("MccX");
            int mtuValue = (int) (engineMtu > 0 ? engineMtu : DEFAULT_MTU);
            builder.setMtu(mtuValue);
            builder.addAddress(address, (int) prefixLen);
            if (routesCsv != null) {
                for (String route : routesCsv.split(",")) {
                    String value = route.trim();
                    int slash = value.indexOf('/');
                    if (slash <= 0) {
                        continue;
                    }
                    try {
                        builder.addRoute(value.substring(0, slash),
                                Integer.parseInt(value.substring(slash + 1)));
                    } catch (Throwable ignored) {
                    }
                }
            }
            if (dnsCsv != null) {
                for (String dns : dnsCsv.split(",")) {
                    String value = dns.trim();
                    if (value.isEmpty()) {
                        continue;
                    }
                    try {
                        builder.addDnsServer(value);
                    } catch (Throwable ignored) {
                    }
                }
            }
            applySplitApps(builder);
            builder.setBlocking(true);
            ParcelFileDescriptor descriptor = builder.establish();
            if (descriptor == null) {
                remember("第二跳 tun 建立失败（未授权）");
                return -1;
            }
            tun = descriptor;
            if (engine != null) {
                engine.setTunFD(descriptor.getFd());
                engine.setVPNState(true);
            }
            remember("第二跳 tun 已建立：" + address + "/" + prefixLen + "，MTU " + mtuValue);
            return descriptor.getFd();
        } catch (Throwable t) {
            remember("第二跳 tun 异常：" + t.getMessage());
            return -1;
        }
    }
    private static List<String> resolveDns(String csv) {
        List<String> out = new ArrayList<String>();
        if (csv != null) {
            for (String part : csv.split(",")) {
                String value = part.trim();
                if (!value.isEmpty()) {
                    out.add(value);
                }
            }
        }
        if (out.isEmpty()) {
            out.add("1.1.1.1");
        }
        return out;
    }

    /**
     * Packages chosen in the settings bypass the tunnel entirely. Missing
     * packages are skipped: an uninstalled app must never block the connect.
     */
    private void applySplitApps(Builder builder) {
        String raw = getSharedPreferences(MainActivity.PREFS, MODE_PRIVATE)
                .getString(MainActivity.KEY_SPLIT_APPS, "");
        if (raw == null || raw.isEmpty()) {
            return;
        }
        int applied = 0;
        for (String part : raw.split(",")) {
            String pkg = part.trim();
            if (pkg.isEmpty()) {
                continue;
            }
            try {
                builder.addDisallowedApplication(pkg);
                applied++;
            } catch (Throwable ignored) {
            }
        }
        if (applied > 0) {
            remember("分应用直连：" + applied + " 个应用不走隧道");
        }
    }

    /**
     * Route policy. "bypass-cn" needs the mainland table the engine downloads;
     * until that exists the only honest option is global with a note in the log.
     */
    private void applyRoutes(Builder builder, String policy, String rules) {
        if ("blacklist".equals(policy)) {
            List<String[]> proxied = SplitRoute.parseProxyCidrs(rules);
            if (proxied.isEmpty()) {
                remember("分流：黑名单，但规则里没有 proxy 网段，本次不抓任何流量");
            } else {
                for (String[] route : proxied) {
                    try {
                        builder.addRoute(route[0], Integer.parseInt(route[1]));
                    } catch (Throwable ignored) {
                    }
                }
                remember("分流：黑名单，只抓 " + proxied.size() + " 个网段");
            }
            return;
        }
        if (!"bypass-cn".equals(policy)) {
            builder.addRoute("0.0.0.0", 0);
            remember("分流：全局");
            return;
        }
        List<int[]> cn = SplitRoute.loadCnRoutes(this);
        if (cn.isEmpty()) {
            builder.addRoute("0.0.0.0", 0);
            remember("分流：大陆路由表未就绪，本次按全局（连上后会下载）");
            return;
        }
        if (Build.VERSION.SDK_INT >= 33) {
            builder.addRoute("0.0.0.0", 0);
            int excluded = 0;
            for (int[] route : cn) {
                try {
                    builder.excludeRoute(new android.net.IpPrefix(
                            InetAddress.getByAddress(SplitRoute.intToBytes(route[0])), route[1]));
                    excluded++;
                } catch (Throwable ignored) {
                }
            }
            remember("分流：绕过大陆（全局 + 排除 " + excluded + " 个网段）");
        } else {
            List<int[]> gaps = SplitRoute.complementV4(cn);
            for (int[] route : gaps) {
                builder.addRoute(SplitRoute.intToIp(route[0]), route[1]);
            }
            remember("分流：绕过大陆（" + gaps.size() + " 条补集路由，API<33 无 excludeRoute）");
        }
    }

    private void refreshCnRoutesIfStale(final String policy) {
        if (!"bypass-cn".equals(policy) || SplitRoute.cacheFresh(this)) {
            return;
        }
        new Thread(new Runnable() {
            public void run() {
                try {
                    Engine_ current = engine;
                    if (current == null) {
                        return;
                    }
                    String info = current.refreshCNRoutes();
                    remember("大陆路由表已更新：" + (info == null ? "" : info));
                } catch (Throwable t) {
                    remember("大陆路由表更新失败：" + t.getMessage());
                }
            }
        }, "cn-routes").start();
    }

    /** The app's own monochrome mark, with a system fallback if it is missing. */
    private int notificationIcon() {
        try {
            int id = getResources().getIdentifier("ic_stat_mccx", "drawable", getPackageName());
            if (id != 0) {
                return id;
            }
        } catch (Throwable ignored) {
        }
        return android.R.drawable.ic_lock_lock;
    }

    private void startForegroundWith(String text) {
        try {
            NotificationManager manager =
                    (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (manager != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                NotificationChannel channel = new NotificationChannel(CHANNEL_ID, "隧道状态",
                        NotificationManager.IMPORTANCE_LOW);
                channel.setShowBadge(false);
                manager.createNotificationChannel(channel);
            }
            Intent open = new Intent(this, MainActivity.class);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                flags |= PendingIntent.FLAG_IMMUTABLE;
            }
            PendingIntent content = PendingIntent.getActivity(this, 0, open, flags);

            Intent stopIntent = new Intent(this, EngineService.class).setAction(ACTION_STOP);
            PendingIntent stopAction = PendingIntent.getService(this, 1, stopIntent, flags);

            Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? new Notification.Builder(this, CHANNEL_ID)
                    : new Notification.Builder(this);
            builder.setContentTitle("MccX")
                    .setContentText(text)
                    .setSmallIcon(notificationIcon())
                    .setOngoing(true)
                    .setContentIntent(content)
                    .addAction(new Notification.Action.Builder(
                            android.R.drawable.ic_menu_close_clear_cancel, "断开", stopAction).build());
            startForeground(NOTIFICATION_ID, builder.build());
        } catch (Throwable ignored) {
        }
    }

    private void updateNotification(String text) {
        try {
            NotificationManager manager =
                    (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (manager == null) {
                return;
            }
            Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? new Notification.Builder(this, CHANNEL_ID)
                    : new Notification.Builder(this);
            builder.setContentTitle("MccX")
                    .setContentText(text)
                    .setSmallIcon(notificationIcon())
                    .setOngoing(true);
            manager.notify(NOTIFICATION_ID, builder.build());
        } catch (Throwable ignored) {
        }
    }
    private void startPoller(final int generation) {
        poller = new Thread(new Runnable() {
            public void run() {
                String previous = "";
                int ticks = 0;
                while (!stopped && generation == pollGeneration) {
                    try {
                        Thread.sleep(POLL_MS);
                    } catch (InterruptedException e) {
                        return;
                    }
                    if (engine == null) {
                        return;
                    }
                    lastTickAt = System.currentTimeMillis();
                    if (!cfgProxyOnly && (tun == null
                            || !new java.io.File("/proc/self/fd/" + tun.getFd()).exists())) {
                        remember("VPN 已被系统收回（tun 失效），正在重连");
                        needRecover = true;
                    }
                    try {
                        applyStatus(engine.statusJSON());
                        ticks++;
                        if ("connected".equals(state) && ticks % 2 == 0) {
                            final String label = (country.isEmpty() ? "已连接" : "已连接 · " + country + " " + exitIP)
                                    + "  ↑" + rate(upBps) + " ↓" + rate(downBps);
                            uiPost(new Runnable() {
                                public void run() {
                                    updateNotification(label);
                                }
                            });
                        }
                        if ("connected".equals(state) && exitIP.isEmpty() && ticks > 15) {
                            remember("引擎报已连接但拿不到出口地址，按半开隧道处理");
                            needRecover = true;
                        }
                        if ("error".equals(state) || needRecover) {
                            needRecover = false;
                            tryRecover();
                            return;
                        }
                        if (!state.equals(previous)) {
                            previous = state;
                            remember("状态：" + state
                                    + (message.isEmpty() ? "" : "（" + message + "）"));
                            final String label = "connected".equals(state)
                                    ? (cfgProxyOnly ? "代理就绪 · " + SOCKS_ADDR
                                    : (country.isEmpty() ? "已连接" : "已连接 · " + country + " " + exitIP))
                                    : ("connecting".equals(state) ? "连接中…" : state);
                            uiPost(new Runnable() {
                                public void run() {
                                    updateNotification(label);
                                }
                            });
                            if ("connected".equals(state)) {
                                running = true;
                            }
                            uiPost(new Runnable() {
                                public void run() {
                                    MccxTileService.requestRefresh(EngineService.this);
                                }
                            });
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "engine-poll");
        poller.start();
    }

    /** Mirrors the engine snapshot into the static fields the UI reads. */
    private static String rate(long bps) {
        if (bps < 1024) {
            return bps + "B/s";
        }
        if (bps < 1024 * 1024) {
            return (bps / 1024) + "KB/s";
        }
        return String.format(java.util.Locale.US, "%.1fMB/s", bps / 1048576.0);
    }

    private static void applyStatus(String json) {
        try {
            JSONObject o = new JSONObject(json);
            state = o.optString("state", state);
            proto = o.optString("proto", proto);
            endpoint = o.optString("endpoint", endpoint);
            exitIP = o.optString("exitIP", exitIP);
            country = o.optString("country", country);
            message = o.optString("message", "");
            egress = o.optString("egress", "");
            latencyMs = o.optLong("latencyMS", latencyMs);
            upBps = o.optLong("upBps", upBps);
            downBps = o.optLong("downBps", downBps);
            upBytes = o.optLong("upBytes", upBytes);
            downBytes = o.optLong("downBytes", downBytes);
            uptimeMs = o.optLong("uptimeMS", uptimeMs);
            needRecover = o.optBoolean("needRecover", needRecover);
        } catch (Throwable ignored) {
        }
    }

    private void uiPost(Runnable action) {
        try {
            android.os.Handler handler = new android.os.Handler(getMainLooper());
            handler.post(action);
        } catch (Throwable ignored) {
        }
    }
    /**
     * Restarts the tunnel after the engine reports a dead session. Capped at
     * three attempts per five minutes: an unrecoverable link should stop, not
     * spin and drain the battery.
     */
    private void tryRecover() {
        long now = System.currentTimeMillis();
        if (recoverWindowStart == 0 || now - recoverWindowStart > 5 * 60 * 1000L) {
            recoverWindowStart = now;
            recoverAttempts = 0;
        }
        if (recoverAttempts >= 3) {
            remember("自动重连已达上限（5 分钟 3 次），停止重试");
            state = "error";
            return;
        }
        recoverAttempts++;
        remember("引擎判定出口已死，自动重连（第 " + recoverAttempts + " 次）");
        teardown();
        try {
            Thread.sleep(700);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        startTunnel(cfgProto, cfgPolicy, cfgDns, cfgIpv6, cfgMtu, cfgRules,
                cfgExitIds, cfgExitLabel, cfgExitCountry, cfgTimeout, cfgProxyOnly);
    }

    /** Drops the engine and the tun but keeps the service alive. */
    private void teardown() {
        try {
            if (engine != null) {
                engine.setVPNState(false);
                engine.disconnect();
            }
        } catch (Throwable ignored) {
        }
        engine = null;
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
        running = false;
        state = "connecting";
    }

    private void stopTunnel() {
        stopped = true;
        running = false;
        state = "";
        proxyOnly = false;
        needRecover = false;
        try {
            if (engine != null) {
                engine.setVPNState(false);
                engine.disconnect();
            }
        } catch (Throwable ignored) {
        }
        engine = null;
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
        stopForeground(true);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }

    public static void start(Context context, String proto, String policy,
                             String dns, boolean ipv6, int mtu, String rules,
                             String exitIds, String exitLabel, String exitCountry, int timeoutSec,
                             boolean proxyOnly) {
        Intent intent = new Intent(context, EngineService.class)
                .setAction(ACTION_START)
                .putExtra(EXTRA_PROTO, proto)
                .putExtra(EXTRA_POLICY, policy)
                .putExtra(EXTRA_DNS, dns)
                .putExtra(EXTRA_IPV6, ipv6)
                .putExtra(EXTRA_MTU, mtu)
                .putExtra(EXTRA_RULES, rules)
                .putExtra(EXTRA_EXIT_IDS, exitIds)
                .putExtra(EXTRA_EXIT_LABEL, exitLabel)
                .putExtra(EXTRA_EXIT_COUNTRY, exitCountry)
                .putExtra(EXTRA_TIMEOUT, timeoutSec)
                .putExtra(EXTRA_PROXY_ONLY, proxyOnly);
        // Action.Start always reaches startForegroundWith() before anything can
        // block, so the foreground-service entry point is safe here and is the
        // only way to start reliably when the app is not in the foreground.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }

    /** Fetches the current VPN Gate node list (blocking; call off the UI thread). */
    public static java.util.List<VpnGate.Node> loadVpnGateNodes(Context context, boolean refresh) {
        try {
            File dir = new File(context.getFilesDir(), "engine");
            if (!dir.exists() && !dir.mkdirs()) {
                return new java.util.ArrayList<VpnGate.Node>();
            }
            Engine_ handle = Engine.newEngine(dir.getAbsolutePath());
            try {
                if (refresh) {
                    handle.refreshVPNGateNodes();
                }
                return VpnGate.parse(handle.vpnGateNodesJSON());
            } finally {
                try {
                    handle.disconnect();
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable t) {
            return new java.util.ArrayList<VpnGate.Node>();
        }
    }

    /** Real OpenVPN handshake test; slower than a ping but it is the real thing. */
    public static String testVpnGateNodes(Context context, String idsCsv) {
        try {
            File dir = new File(context.getFilesDir(), "engine");
            if (!dir.exists() && !dir.mkdirs()) {
                return "";
            }
            Engine_ handle = Engine.newEngine(dir.getAbsolutePath());
            try {
                return handle.testOpenVPNNodes(idsCsv);
            } finally {
                try {
                    handle.disconnect();
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable t) {
            return "";
        }
    }

    public static void stop(Context context) {
        context.startService(new Intent(context, EngineService.class).setAction(ACTION_STOP));
    }
}


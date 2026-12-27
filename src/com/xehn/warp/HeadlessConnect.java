package com.xehn.warp;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;

/**
 * Connect path used by the quick-settings tile: no activity, no UI.
 *
 * <p>The tile can only do this once VPN consent exists (the consent dialog needs
 * an Activity), so the tile falls back to opening the app on the very first run.
 * Settings are read from the same preferences the settings screen writes.
 */
public final class HeadlessConnect {

    private static final String[] PROTOS = {"wg", "awg", "masque", "masque-h2", "wwarp"};
    private static final int[] MTUS = {1280, 1400, 1420, 1500};
    private static final int[] TIMEOUTS = {3, 5, 8};
    private static final String[] DNS = {"auto", "1.1.1.1", "8.8.8.8", "223.5.5.5", "119.29.29.29"};

    public static volatile String lastError = "";
    public static volatile long lastErrorAt;
    public static volatile boolean connecting;

    private HeadlessConnect() {
    }

    public static boolean consentGranted(Context context) {
        try {
            return VpnService.prepare(context) == null;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Cancel an in-flight connect and forget the last error. */
    public static void cancel() {
        connecting = false;
        lastError = "";
        lastErrorAt = 0;
    }

    public static void connect(Context context) {
        if (connecting) {
            return;
        }
        connecting = true;
        lastError = "";
        lastErrorAt = 0;
        final Context app = context.getApplicationContext();
        final SharedPreferences prefs = app.getSharedPreferences(MainActivity.PREFS, Context.MODE_PRIVATE);
        if (prefs.getInt(MainActivity.KEY_ENGINE, 0) == 1) {
            startUpstream(app, prefs);
            watchUpstream(app);
            return;
        }
        // Built-in WireGuard runs inside a foreground service; the scan can take
        // seconds and a background thread would lose the right to start the VPN.
        try {
            WgConnectService.start(app);
        } catch (Throwable t) {
            connecting = false;
            lastError = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
            lastErrorAt = System.currentTimeMillis();
            MccxTileService.requestRefresh(app);
        }
    }

    /** Stop whichever engine is up, including an in-flight connect. */
    public static void stopAll(Context context) {
        final Context app = context.getApplicationContext();
        cancel();
        try {
            context.stopService(new Intent(context, WgConnectService.class));
        } catch (Throwable ignored) {
        }
        try {
            if (EngineService.running) {
                EngineService.stop(context);
            }
        } catch (Throwable ignored) {
        }
        try {
            if (TunnelManager.isUp()) {
                new Thread(new Runnable() {
                    public void run() {
                        try {
                            TunnelManager.down();
                        } catch (Throwable ignored) {
                        }
                        MccxTileService.requestRefresh(app);
                    }
                }, "headless-down").start();
            }
        } catch (Throwable ignored) {
        }
        MccxTileService.requestRefresh(app);
    }

    private static void startUpstream(Context context, SharedPreferences prefs) {
        try {
            int protoIndex = clamp(prefs.getInt(MainActivity.KEY_PROTO, 0), PROTOS.length);
            int policyIndex = prefs.getInt(MainActivity.KEY_POLICY, 0);
            String policy = policyIndex == 1 ? "bypass-cn" : (policyIndex == 2 ? "blacklist" : "global");
            int dnsIndex = clamp(prefs.getInt(MainActivity.KEY_DNS, 0), DNS.length);
            String dns = DNS[dnsIndex];
            if ("auto".equals(dns)) {
                dns = "global".equals(policy) ? "1.1.1.1" : "223.5.5.5";
            }
            int mtu = MTUS[clamp(prefs.getInt(MainActivity.KEY_MTU, 0), MTUS.length)];
            int timeout = TIMEOUTS[clamp(prefs.getInt(MainActivity.KEY_TIMEOUT, 1), TIMEOUTS.length)];
            String exitIds = prefs.getString(MainActivity.KEY_EXIT_CANDIDATES, "");
            if (exitIds.isEmpty()) {
                exitIds = prefs.getString(MainActivity.KEY_EXIT_IDS, "");
            }
            EngineService.start(context, PROTOS[protoIndex], policy, dns,
                    prefs.getBoolean(MainActivity.KEY_IPV6, false), mtu,
                    prefs.getString(MainActivity.KEY_RULES, ""),
                    exitIds,
                    prefs.getString(MainActivity.KEY_EXIT_LABEL, ""),
                    prefs.getString(MainActivity.KEY_EXIT_COUNTRY, ""),
                    timeout,
                    prefs.getBoolean(MainActivity.KEY_PROXY_ONLY, false));
            LogStore.append("快捷连接：上游引擎 " + PROTOS[protoIndex]);
        } catch (Throwable t) {
            lastError = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
            lastErrorAt = System.currentTimeMillis();
            connecting = false;
            LogStore.append("快捷连接失败：" + lastError);
        }
    }

    /** The upstream engine connects asynchronously; hold "connecting" until it reports. */
    private static void watchUpstream(final Context app) {
        new Thread(new Runnable() {
            public void run() {
                long deadline = System.currentTimeMillis() + 45_000L;
                while (System.currentTimeMillis() < deadline) {
                    if (EngineService.connected()) {
                        connecting = false;
                        MccxTileService.requestRefresh(app);
                        LogStore.append("快捷连接：上游引擎已连接");
                        return;
                    }
                    if ("error".equals(EngineService.state)) {
                        lastError = EngineService.message.isEmpty() ? "引擎连接失败" : EngineService.message;
                        lastErrorAt = System.currentTimeMillis();
                        connecting = false;
                        MccxTileService.requestRefresh(app);
                        return;
                    }
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                if (!EngineService.running) {
                    lastError = "引擎服务没有启动";
                    lastErrorAt = System.currentTimeMillis();
                }
                connecting = false;
                MccxTileService.requestRefresh(app);
            }
        }, "headless-watch").start();
    }

    private static int clamp(int index, int size) {
        return index < 0 || index >= size ? 0 : index;
    }

}

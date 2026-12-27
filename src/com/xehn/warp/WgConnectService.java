package com.xehn.warp;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.IBinder;

/**
 * Foreground home for the built-in WireGuard connection started from the
 * Quick Settings tile.
 *
 * <p>The scan + registration can take several seconds; once the translucent
 * trampoline activity has finished, a plain background thread would lose the
 * right to start the WireGuard backend's service. Running inside a foreground
 * service keeps the app in the foreground for the whole connect.
 */
public final class WgConnectService extends Service {

    public static final String ACTION_START = "com.xehn.warp.WG_START";
    private static final String CHANNEL_ID = "mccx-tunnel";
    private static final int NOTIFICATION_ID = 1002;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        startForegroundWith("正在连接（内置 WireGuard）…");
        final Context app = getApplicationContext();
        new Thread(new Runnable() {
            public void run() {
                try {
                    SharedPreferences prefs = app.getSharedPreferences(MainActivity.PREFS, Context.MODE_PRIVATE);
                    Warp.Account existing = Warp.Account.fromJson(prefs.getString(MainActivity.KEY_ACCOUNT, ""));
                    int portIndex = prefs.getInt(MainActivity.KEY_PORT, 2);
                    int port = MainActivity.PORTS[Math.max(0, Math.min(portIndex, MainActivity.PORTS.length - 1))];
                    Warp.Result result = Warp.generate("wg", port, true, existing, LOGGER);
                    prefs.edit().putString(MainActivity.KEY_ACCOUNT, result.account.toJson()).apply();
                    TunnelManager.attach(app, null);
                    TunnelManager.up(result.config);
                    LogStore.append("快捷连接：隧道已建立 " + result.endpoint);
                    HeadlessConnect.lastError = "";
                    HeadlessConnect.lastErrorAt = 0;
                } catch (Throwable t) {
                    HeadlessConnect.lastError = t.getMessage() == null
                            ? t.getClass().getSimpleName() : t.getMessage();
                    HeadlessConnect.lastErrorAt = System.currentTimeMillis();
                    LogStore.append("快捷连接失败：" + HeadlessConnect.lastError);
                } finally {
                    HeadlessConnect.connecting = false;
                    MccxTileService.requestRefresh(app);
                    stopForeground(true);
                    stopSelf();
                }
            }
        }, "wg-headless").start();
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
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
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                flags |= PendingIntent.FLAG_IMMUTABLE;
            }
            PendingIntent content = PendingIntent.getActivity(this, 0,
                    new Intent(this, MainActivity.class), flags);
            Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? new Notification.Builder(this, CHANNEL_ID)
                    : new Notification.Builder(this);
            builder.setContentTitle("MccX")
                    .setContentText(text)
                    .setSmallIcon(notificationIcon())
                    .setOngoing(true)
                    .setContentIntent(content);
            startForeground(NOTIFICATION_ID, builder.build());
        } catch (Throwable ignored) {
        }
    }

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

    public static void start(Context context) {
        Intent intent = new Intent(context, WgConnectService.class).setAction(ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent);
        } else {
            context.startService(intent);
        }
    }

    private static final Warp.Log LOGGER = new Warp.Log() {
        public void log(String line) {
            LogStore.append(line);
        }
    };
}

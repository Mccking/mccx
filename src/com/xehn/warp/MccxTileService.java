package com.xehn.warp;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/**
 * Quick Settings tile: one tap to connect, one tap to cancel or disconnect.
 *
 * <p>State is derived from the engine services instead of a single boolean, so
 * the tile shows "connecting" while the tunnel is actually being built and
 * "failed" only for a short window after an error. The tile is also told to
 * refresh when the app changes state ({@link #requestRefresh}), otherwise it
 * would only update when the panel is opened.
 */
public final class MccxTileService extends TileService {

    private static final long ERROR_WINDOW_MS = 20_000L;
    private static final long[] REFRESH_DELAYS = {1500, 4000, 8000, 15000, 25000};

    @Override
    public void onTileAdded() {
        requestListeningState(this, new ComponentName(this, MccxTileService.class));
    }

    @Override
    public void onStartListening() {
        refreshTile();
    }

    /** Lets the app push tile updates when a connection changes state. */
    public static void requestRefresh(Context context) {
        try {
            TileService.requestListeningState(context,
                    new ComponentName(context, MccxTileService.class));
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onClick() {
        if (isConnected() || isConnecting()) {
            // One tap while connected or connecting means "stop".
            stopEverything();
            refreshTile();
            scheduleRefreshes();
            return;
        }
        if (HeadlessConnect.consentGranted(this)) {
            HeadlessConnect.connect(this);
            refreshTile();
            scheduleRefreshes();
            return;
        }
        // Only the very first run needs the activity, for the consent dialog.
        Intent intent = new Intent(this, MainActivity.class)
                .setAction(MainActivity.ACTION_CONNECT)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        collapseTo(intent);
        refreshTile();
    }

    private void scheduleRefreshes() {
        Handler handler = new Handler(Looper.getMainLooper());
        for (final long delay : REFRESH_DELAYS) {
            handler.postDelayed(new Runnable() {
                public void run() {
                    refreshTile();
                }
            }, delay);
        }
    }

    private boolean isConnected() {
        try {
            if (EngineService.running && EngineService.connected()) {
                return true;
            }
            return TunnelManager.isUp();
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean isConnecting() {
        try {
            if (EngineService.running && !EngineService.connected()
                    && !"error".equals(EngineService.state)) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return HeadlessConnect.connecting;
    }

    private boolean recentError() {
        return !HeadlessConnect.lastError.isEmpty()
                && System.currentTimeMillis() - HeadlessConnect.lastErrorAt < ERROR_WINDOW_MS;
    }

    private void stopEverything() {
        HeadlessConnect.cancel();
        try {
            if (EngineService.running) {
                EngineService.stop(this);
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
                    }
                }, "tile-down").start();
            }
        } catch (Throwable ignored) {
        }
    }

    /** Android 14 wants a PendingIntent; older releases take the Intent. */
    private void collapseTo(Intent intent) {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                PendingIntent pending = PendingIntent.getActivity(this, 0, intent,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                startActivityAndCollapse(pending);
            } else {
                startActivityAndCollapse(intent);
            }
        } catch (Throwable ignored) {
        }
    }

    private void refreshTile() {
        try {
            Tile tile = getQsTile();
            if (tile == null) {
                return;
            }
            if (isConnected()) {
                String label = "MccX · 已连接";
                String subtitle = "";
                if (EngineService.running && !EngineService.country.isEmpty()) {
                    subtitle = EngineService.country + " " + EngineService.exitIP;
                }
                if (EngineService.proxyOnly) {
                    label = "MccX · 代理模式";
                    subtitle = EngineService.SOCKS_ADDR;
                }
                tile.setState(Tile.STATE_ACTIVE);
                tile.setLabel(label);
                setSubtitle(tile, subtitle);
            } else if (isConnecting()) {
                tile.setState(Tile.STATE_INACTIVE);
                tile.setLabel("MccX · 连接中");
                setSubtitle(tile, "点一下取消");
            } else if (recentError()) {
                tile.setState(Tile.STATE_INACTIVE);
                tile.setLabel("MccX · 连接失败");
                setSubtitle(tile, HeadlessConnect.lastError);
            } else {
                tile.setState(Tile.STATE_INACTIVE);
                tile.setLabel("MccX");
                setSubtitle(tile, "点击连接");
            }
            tile.updateTile();
        } catch (Throwable ignored) {
        }
    }

    private static void setSubtitle(Tile tile, String subtitle) {
        try {
            if (Build.VERSION.SDK_INT >= 29 && subtitle != null && !subtitle.isEmpty()) {
                tile.setSubtitle(subtitle.length() > 40 ? subtitle.substring(0, 40) : subtitle);
            }
        } catch (Throwable ignored) {
        }
    }
}

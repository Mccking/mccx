package com.xehn.warp;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/**
 * Invisible bridge between the Quick Settings tile and the services.
 *
 * <p>Since Android 12 a tile tap grants no background-foreground-service
 * exemption, so calling {@code startForegroundService} straight from the tile
 * throws {@code ForegroundServiceStartNotAllowedException} and the tap looks
 * dead. A translucent activity started with {@code startActivityAndCollapse}
 * is the supported path: it is a real foreground context for the one moment
 * needed to hand over to the service, then finishes before anything is drawn.
 */
public final class TileTrampolineActivity extends Activity {

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            boolean up = EngineService.running || TunnelManager.isUp();
            boolean busy = HeadlessConnect.connecting
                    || (EngineService.running && !EngineService.connected());
            if (up || busy) {
                HeadlessConnect.stopAll(this);
            } else if (!HeadlessConnect.consentGranted(this)) {
                Intent consent = new Intent(this, MainActivity.class)
                        .setAction(MainActivity.ACTION_CONNECT)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                startActivity(consent);
            } else {
                HeadlessConnect.connect(this);
            }
        } catch (Throwable ignored) {
        }
        finish();
        overridePendingTransition(0, 0);
    }
}

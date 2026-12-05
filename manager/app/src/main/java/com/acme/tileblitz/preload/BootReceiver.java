package com.acme.tileblitz.preload;

import static com.acme.tileblitz.preload.AppZygotePreload.TAG;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import com.acme.tileblitz.ui.util.KsuCliKt;

public class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) {
            return;
        }
        var action = intent.getAction();
        if (!Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !"com.acme.tileblitz.preload.LAUNCH".equals(action)) {
            return;
        }
        if (KsuCliKt.rootAvailable()) return;
        try {
            context.startService(new Intent(context, PreloadService.class));
            Log.i(TAG, "PreloadService started from boot action: " + action);
        } catch (Throwable e) {

            Log.e(TAG, "Failed to start PreloadService from boot action: " + action, e);
        }
    }
}

/*
 * This file is part of Sui.
 *
 * Sui is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Sui is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Sui.  If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2021-2026 Sui Contributors
 */

package rikka.sui.server.bridge;

import static rikka.sui.server.ServerConstants.LOGGER;

import android.annotation.SuppressLint;
import android.os.Handler;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ServiceManager;
import java.lang.reflect.Field;
import java.util.Map;
import rikka.sui.server.SuiService;
import rikka.sui.util.BridgeConstants;

public class BridgeServiceClient {

    private static class DeathRecipient implements IBinder.DeathRecipient {

        private final IBinder binder;
        private final Handler handler;
        private final Listener listener;

        DeathRecipient(IBinder binder, Handler handler, Listener listener) {
            this.binder = binder;
            this.handler = handler;
            this.listener = listener;
        }

        @Override
        public void binderDied() {
            // Serialize death notifications and registration on the server's main handler.
            // A stale notification must not invalidate a replacement bridge.
            handler.post(this::handleDeath);
        }

        private void handleDeath() {
            if (linkedDeathRecipient != this) return;
            linkedDeathRecipient = null;
            LOGGER.i("service %s is dead.", BridgeConstants.SERVICE_NAME);
            clearServiceManagerCache();
            listener.onSystemServerRestarted();
        }
    }

    @SuppressLint("DiscouragedPrivateApi")
    private static void clearServiceManagerCache() {
        try {
            //noinspection JavaReflectionMemberAccess
            Field field = ServiceManager.class.getDeclaredField("sServiceManager");
            field.setAccessible(true);
            field.set(null, null);

            //noinspection JavaReflectionMemberAccess
            field = ServiceManager.class.getDeclaredField("sCache");
            field.setAccessible(true);
            Object sCache = field.get(null);
            if (sCache instanceof Map) {
                //noinspection rawtypes
                ((Map) sCache).clear();
            }
            LOGGER.i("clear ServiceManager");
        } catch (Throwable e) {
            LOGGER.w(e, "clear ServiceManager");
        }
    }

    public interface Listener {

        void onSystemServerRestarted();
    }

    // Accessed only on the server's main handler.
    private static DeathRecipient linkedDeathRecipient;

    private static void linkBridgeServiceDeathRecipient(IBinder bridgeService, Handler handler, Listener listener)
            throws Throwable {
        DeathRecipient previous = linkedDeathRecipient;
        if (previous != null && previous.binder == bridgeService) return;
        DeathRecipient recipient = new DeathRecipient(bridgeService, handler, listener);
        bridgeService.linkToDeath(recipient, 0);
        linkedDeathRecipient = recipient;
        if (previous != null) {
            try {
                previous.binder.unlinkToDeath(previous, 0);
            } catch (java.util.NoSuchElementException ignored) {
                // The old bridge may already have died. Its queued callback is stale.
            }
        }
    }

    // A single attempt on the main handler; the caller owns the retry schedule.
    // Never restart Zygote: Zygisk may be disabled or Sui may have been loaded late.
    public static boolean send(Handler handler, Listener listener) {
        Parcel data = null;
        Parcel reply = null;
        try {
            IBinder bridgeService = ServiceManager.getService(BridgeConstants.SERVICE_NAME);
            if (bridgeService == null || !bridgeService.pingBinder()) return false;
            linkBridgeServiceDeathRecipient(bridgeService, handler, listener);
            data = Parcel.obtain();
            reply = Parcel.obtain();
            data.writeInterfaceToken(BridgeConstants.SERVICE_DESCRIPTOR);
            data.writeInt(BridgeConstants.ACTION_SEND_BINDER);
            data.writeStrongBinder(SuiService.getInstance());
            if (!bridgeService.transact(BridgeConstants.TRANSACTION_CODE, data, reply, 0)) return false;
            reply.readException();
            return true;
        } catch (Throwable e) {
            LOGGER.w(e, "send binder");
            return false;
        } finally {
            if (data != null) data.recycle();
            if (reply != null) reply.recycle();
        }
    }

    public static void notifyStarted() {
        IBinder bridgeService = ServiceManager.getService(BridgeConstants.SERVICE_NAME);
        if (bridgeService == null) {
            return;
        }

        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        boolean res = false;
        try {
            data.writeInterfaceToken(BridgeConstants.SERVICE_DESCRIPTOR);
            data.writeInt(BridgeConstants.ACTION_NOTIFY_FINISHED);
            res = bridgeService.transact(BridgeConstants.TRANSACTION_CODE, data, reply, 0);
            reply.readException();
        } catch (Throwable e) {
            LOGGER.e(e, "notify started");
        } finally {
            data.recycle();
            reply.recycle();
        }

        if (res) {
            LOGGER.i("notify started");
        } else {
            LOGGER.w("notify started");
        }
    }

    public static boolean syncUids(
            int[] hiddenUids,
            int[] rootUids,
            int[] deniedUids,
            int[] shellUids,
            int defaultFlags,
            boolean legacyCompatEnabled) {
        IBinder bridgeService = ServiceManager.getService(BridgeConstants.SERVICE_NAME);
        if (bridgeService == null) {
            return false;
        }

        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(BridgeConstants.SERVICE_DESCRIPTOR);
            data.writeInt(BridgeConstants.ACTION_SYNC_UIDS);
            data.writeIntArray(hiddenUids);
            data.writeIntArray(rootUids);
            data.writeIntArray(shellUids);
            data.writeInt(defaultFlags);
            data.writeIntArray(deniedUids);
            data.writeInt(legacyCompatEnabled ? 1 : 0);
            if (!bridgeService.transact(BridgeConstants.TRANSACTION_CODE, data, reply, 0)) {
                return false;
            }
            reply.readException();
            return true;
        } catch (Throwable e) {
            LOGGER.e(e, "sync uids");
            return false;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }
}

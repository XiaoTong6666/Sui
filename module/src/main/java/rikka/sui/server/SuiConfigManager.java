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

package rikka.sui.server;

import android.os.Handler;
import android.os.HandlerThread;
import androidx.annotation.Nullable;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import rikka.shizuku.server.ConfigManager;

public class SuiConfigManager extends ConfigManager {

    public static final int DEFAULT_UID = -1;
    private static final int FLAG_GLOBAL_SETTINGS_INITIALIZED = 1 << 30;
    private static final int FLAG_MONET_DISABLED = 1 << 1;
    public static final int FLAG_LEGACY_SHIZUKU_BINDER_COMPAT = 1 << 2;
    private static final int FLAG_KSU_NO_ESCAPE = 1 << 3;
    private static final int FLAG_RETIRED_ADB_ROOT_MODE = 1 << 4; // Ignore the old one-boot setting.
    private static final int FLAG_ADB_ROOT_ALWAYS = 1 << 5;
    private static final int FLAG_ADB_ROOT_ZN_INJECTION = 1 << 8;
    public static final int MASK_UI_APPEARANCE = (1 << 6) | (1 << 7);
    private static final File SETTINGS_CONFIG = new File(ServerConstants.SETTINGS_CONF);
    private static final File LEGACY_KSU_NO_ESCAPE_MARKER = new File(ServerConstants.DATA_DIR, "ksu_no_escape");
    private static final File ADB_ROOT_APPLY_STATUS = new File(ServerConstants.ADB_ROOT_APPLY_STATUS);
    private static final File LEGACY_SHORTCUT_TOKEN = new File(ServerConstants.DATA_DIR, "shortcut_token");
    private static final File LEGACY_ADB_ROOT_ENABLED = new File(ServerConstants.DATA_DIR, "enable_adb_root");
    private static final File LEGACY_ADB_ROOT_INJECTION =
            new File(ServerConstants.DATA_DIR, "enable_adb_root_injection");
    private static final File LEGACY_ADB_ROOT_OFF_REQUEST = new File(ServerConstants.DATA_DIR, "adb_root_off_request");
    private static final File BOOT_ID = new File("/proc/sys/kernel/random/boot_id");
    private static final String SHELL_CONFIG_FILENAME = "sui_uids.txt";
    private static final String SHORTCUT_TOKEN_KEY = "shortcut_token";
    private static final long SHELL_SYNC_DEBOUNCE_MS = 200;
    private static final long SHELL_SYNC_WAIT_TIMEOUT_MS = 5000;
    private static final String SHELL_TRANSITION_PREFIX = "#transition:";
    private static final String SHELL_COUNT_PREFIX = "#count:";
    private static final HandlerThread SHELL_SYNC_THREAD = new HandlerThread("sui-shell-sync");
    private static final Handler SHELL_SYNC_HANDLER;
    private static final AtomicLong SHELL_TRANSITION_COUNTER =
            new AtomicLong(Math.max(1L, android.os.SystemClock.elapsedRealtimeNanos()));

    private static android.os.FileObserver shellConfigObserver;

    static {
        SHELL_SYNC_THREAD.start();
        SHELL_SYNC_HANDLER = new Handler(SHELL_SYNC_THREAD.getLooper());
    }

    private static SuiConfigManager instance;

    public static SuiConfigManager getInstance() {
        if (instance == null) {
            instance = new SuiConfigManager();
        }
        return instance;
    }

    public static SuiConfig load() {
        if (SuiService.isShellMode()) {
            LOGGER.i("SuiConfigManager: shell mode, starting with empty config and setting up FileObserver");
            return new SuiConfig();
        }
        SuiConfig config = SuiDatabase.readConfig();
        if (config == null) {
            LOGGER.e("SuiConfigManager: failed to read database, starting empty");
            return new SuiConfig();
        }
        LOGGER.i("SuiConfigManager: Loaded " + config.packages.size() + " packages from database.");
        return config;
    }

    public static final int UID_GLOBAL_SETTINGS = -2;

    private final SuiConfig config;
    private final Map<Integer, SuiConfig.PackageEntry> packageIndex = new HashMap<>();
    private final Runnable syncUidsToShellFileRunnable = () -> syncUidsToShellFile(nextShellTransitionId());
    private int[] hiddenUidsCache;
    private int[] rootUidsCache;
    private int[] deniedUidsCache;
    private int[] shellUidsCache;
    private String shortcutToken;
    private final Object shellReloadLock = new Object();
    private long lastAppliedShellTransitionId = -1;
    private ShellReloadResult lastShellReloadResult = ShellReloadResult.notApplied(-1);

    static final class ShellReloadResult {
        final long transitionId;
        final boolean applied;
        final java.util.List<SuiService.ClientFallback> fallbacks;

        ShellReloadResult(long transitionId, boolean applied, java.util.List<SuiService.ClientFallback> fallbacks) {
            this.transitionId = transitionId;
            this.applied = applied;
            this.fallbacks = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(fallbacks));
        }

        static ShellReloadResult notApplied(long transitionId) {
            return new ShellReloadResult(transitionId, false, java.util.Collections.emptyList());
        }
    }

    private static long nextShellTransitionId() {
        return SHELL_TRANSITION_COUNTER.incrementAndGet();
    }

    public SuiConfigManager() {
        this.config = load();
        synchronized (this) {
            rebuildPackageIndexLocked();
        }
        if (SuiService.isShellMode()) {
            if (shellConfigObserver == null) {
                shellConfigObserver = createShellConfigObserver();
                shellConfigObserver.startWatching();
            }
            reloadShellConfigFromFile(0);
        } else {
            Settings initial = readSettings();
            if (SuiService.isKsuNoEscapeUnsupported() && initial.ksuNoEscape) {
                LOGGER.w("KernelSU no-escape is unsupported; disabling the option");
                try {
                    setGlobalSettings(getGlobalSettings(initial) & ~FLAG_KSU_NO_ESCAPE, null, initial);
                } catch (IllegalStateException e) {
                    LOGGER.w(e, "Failed to disable unsupported KernelSU no-escape option");
                }
            }
            syncUidsToShellFile(nextShellTransitionId());
        }
    }

    private File getShellDir() {
        return new File(SuiService.isShellMode() ? SuiService.getFilesPath() : SuiService.getShellFilesPath());
    }

    private File getShellConfigFile() {
        return new File(getShellDir(), SHELL_CONFIG_FILENAME);
    }

    private void rebuildPackageIndexLocked() {
        packageIndex.clear();
        for (SuiConfig.PackageEntry entry : config.packages) {
            packageIndex.put(entry.uid, entry);
        }
    }

    private void invalidateUidCacheLocked() {
        hiddenUidsCache = null;
        rootUidsCache = null;
        deniedUidsCache = null;
        shellUidsCache = null;
    }

    private ShellReloadResult reloadShellConfigFromFile(long expectedTransitionId) {
        synchronized (shellReloadLock) {
            return reloadShellConfigFromFileLocked(expectedTransitionId);
        }
    }

    private ShellReloadResult reloadShellConfigFromFileLocked(long expectedTransitionId) {
        try {
            java.io.File file = getShellConfigFile();
            if (!file.exists()) return ShellReloadResult.notApplied(expectedTransitionId);

            long transitionId;
            java.util.List<SuiConfig.PackageEntry> packages = new java.util.ArrayList<>();
            try (BufferedReader br = new BufferedReader(new FileReader(file))) {
                String line = br.readLine();
                if (line == null || !line.startsWith(SHELL_TRANSITION_PREFIX)) {
                    throw new IOException("Missing shell config transition");
                }
                transitionId = Long.parseLong(line.substring(SHELL_TRANSITION_PREFIX.length()));
                if (transitionId <= 0) throw new IOException("Invalid shell config transition");
                while ((line = br.readLine()) != null && !line.startsWith(SHELL_COUNT_PREFIX)) {
                    int separator = line.indexOf(':');
                    if (separator <= 0) throw new IOException("Invalid shell config entry");
                    int uid = Integer.parseInt(line.substring(0, separator));
                    int flags = Integer.parseInt(line.substring(separator + 1));
                    packages.add(new SuiConfig.PackageEntry(uid, flags));
                }
                if (!(SHELL_COUNT_PREFIX + packages.size()).equals(line) || br.readLine() != null) {
                    throw new IOException("Incomplete shell config");
                }
            }

            if (expectedTransitionId != 0 && transitionId != expectedTransitionId) {
                LOGGER.w("Shell config transition mismatch: expected=%d actual=%d", expectedTransitionId, transitionId);
                return ShellReloadResult.notApplied(transitionId);
            }

            synchronized (this) {
                if (transitionId != 0 && transitionId == lastAppliedShellTransitionId) {
                    return lastShellReloadResult;
                }
                if (transitionId != 0 && lastAppliedShellTransitionId > transitionId) {
                    LOGGER.w(
                            "Ignore stale shell config transition %d, last applied is %d",
                            transitionId, lastAppliedShellTransitionId);
                    return ShellReloadResult.notApplied(transitionId);
                }
                config.packages.clear();
                config.packages.addAll(packages);
                rebuildPackageIndexLocked();
                invalidateUidCacheLocked();
            }

            java.util.List<SuiService.ClientFallback> fallbacks = java.util.Collections.emptyList();
            SuiService service = SuiService.getInstance();
            if (service != null && service.getClientManager() != null) {
                fallbacks = service.onShellConfigReloaded();
            }

            ShellReloadResult result = new ShellReloadResult(transitionId, true, fallbacks);
            synchronized (this) {
                if (transitionId != 0) {
                    lastAppliedShellTransitionId = transitionId;
                    lastShellReloadResult = result;
                }
            }
            LOGGER.i("Shell server reloaded config, apps: " + config.packages.size());
            return result;
        } catch (Throwable e) {
            LOGGER.e(e, "reload shell config");
            return ShellReloadResult.notApplied(expectedTransitionId);
        }
    }

    public ShellReloadResult reloadShellConfig(long expectedTransitionId) {
        if (SuiService.isShellMode()) {
            return reloadShellConfigFromFile(expectedTransitionId);
        }
        return ShellReloadResult.notApplied(expectedTransitionId);
    }

    private boolean syncUidsToShellFile(long transitionId) {
        if (SuiService.isShellMode()) return false;
        try {
            StringBuilder sb = new StringBuilder();
            sb.append(SHELL_TRANSITION_PREFIX).append(transitionId).append("\n");
            synchronized (this) {
                for (SuiConfig.PackageEntry entry : config.packages) {
                    sb.append(entry.uid).append(":").append(entry.flags).append("\n");
                }
                sb.append(SHELL_COUNT_PREFIX).append(config.packages.size()).append("\n");
            }
            java.io.File dir = getShellDir();
            if (!dir.exists()) dir.mkdirs();
            java.io.File file = new java.io.File(dir, SHELL_CONFIG_FILENAME);
            java.io.File tempFile = new java.io.File(dir, SHELL_CONFIG_FILENAME + ".tmp");
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(tempFile)) {
                fos.write(sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                // The shell observer may open the snapshot as soon as rename publishes it.
                android.system.Os.fchmod(fos.getFD(), 0644);
                fos.getFD().sync();
            }
            if (!tempFile.renameTo(file)) {
                LOGGER.w("Failed to atomically replace shell config file");
                return false;
            }
            return true;
        } catch (Throwable e) {
            LOGGER.e(e, "sync uids to shell");
            return false;
        }
    }

    public long syncUidsToShellFileNow() {
        if (SuiService.isShellMode()) return -1;
        SHELL_SYNC_HANDLER.removeCallbacks(syncUidsToShellFileRunnable);
        final java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        final AtomicBoolean success = new AtomicBoolean(false);
        final long transitionId = nextShellTransitionId();
        SHELL_SYNC_HANDLER.post(() -> {
            try {
                success.set(syncUidsToShellFile(transitionId));
            } finally {
                latch.countDown();
            }
        });
        try {
            if (!latch.await(SHELL_SYNC_WAIT_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                LOGGER.w("syncUidsToShellFileNow timed out after %d ms", SHELL_SYNC_WAIT_TIMEOUT_MS);
                return -1;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOGGER.w(e, "syncUidsToShellFileNow interrupted");
            return -1;
        }
        return success.get() ? transitionId : -1;
    }

    private void scheduleSyncUidsToShellFile() {
        if (SuiService.isShellMode()) return;
        SHELL_SYNC_HANDLER.removeCallbacks(syncUidsToShellFileRunnable);
        SHELL_SYNC_HANDLER.postDelayed(syncUidsToShellFileRunnable, SHELL_SYNC_DEBOUNCE_MS);
    }

    @SuppressWarnings("deprecation")
    private android.os.FileObserver createShellConfigObserver() {
        final File shellDir = getShellDir();
        return new android.os.FileObserver(
                shellDir.getAbsolutePath(), android.os.FileObserver.CLOSE_WRITE | android.os.FileObserver.MOVED_TO) {
            @Override
            public void onEvent(int event, String path) {
                if (SHELL_CONFIG_FILENAME.equals(path)) {
                    reloadShellConfigFromFile(0);
                }
            }
        };
    }

    private static boolean isValidRequestToken(String value) {
        if (value == null || value.length() != 36) return false;
        for (int i = 0; i < 36; i++) {
            char c = value.charAt(i);
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (c != '-') return false;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    private static final class Settings {
        final boolean adbRootEnabled;
        final boolean adbRootZn;
        final String adbRootRequest;
        final boolean ksuNoEscape;

        Settings() {
            this(false, false, "", false);
        }

        Settings(boolean adbRootEnabled, boolean adbRootZn, String adbRootRequest, boolean ksuNoEscape) {
            this.adbRootEnabled = adbRootEnabled;
            this.adbRootZn = adbRootZn;
            this.adbRootRequest = adbRootRequest;
            this.ksuNoEscape = ksuNoEscape;
        }

        boolean sameAs(Settings other) {
            return adbRootEnabled == other.adbRootEnabled
                    && adbRootZn == other.adbRootZn
                    && adbRootRequest.equals(other.adbRootRequest)
                    && ksuNoEscape == other.ksuNoEscape;
        }
    }

    private static @Nullable Settings parseSettings(File file) throws IOException {
        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            if (!"v1".equals(reader.readLine())) return null;
            String enabledLine = reader.readLine();
            String znLine = reader.readLine();
            String requestLine = reader.readLine();
            String ksuLine = reader.readLine();
            if (enabledLine == null
                    || znLine == null
                    || requestLine == null
                    || ksuLine == null
                    || reader.readLine() != null) {
                return null;
            }
            if (!"adb_root_enabled=0".equals(enabledLine) && !"adb_root_enabled=1".equals(enabledLine)) return null;
            if (!"adb_root_zn=0".equals(znLine) && !"adb_root_zn=1".equals(znLine)) return null;
            if (!requestLine.startsWith("adb_root_request=")) return null;
            if (!"ksu_no_escape=0".equals(ksuLine) && !"ksu_no_escape=1".equals(ksuLine)) return null;
            String request = requestLine.substring("adb_root_request=".length());
            if (!request.isEmpty() && !isValidRequestToken(request)) return null;
            return new Settings(
                    "adb_root_enabled=1".equals(enabledLine),
                    "adb_root_zn=1".equals(znLine),
                    request,
                    "ksu_no_escape=1".equals(ksuLine));
        }
    }

    private static void writeSettings(Settings settings) throws IOException, android.system.ErrnoException {
        String content = "v1\nadb_root_enabled="
                + (settings.adbRootEnabled ? 1 : 0)
                + "\nadb_root_zn="
                + (settings.adbRootZn ? 1 : 0)
                + "\nadb_root_request="
                + settings.adbRootRequest
                + "\nksu_no_escape="
                + (settings.ksuNoEscape ? 1 : 0)
                + "\n";
        File temp = File.createTempFile(SETTINGS_CONFIG.getName() + ".", ".tmp", new File(ServerConstants.DATA_DIR));
        try {
            android.system.Os.chmod(temp.getAbsolutePath(), 0600);
            try (java.io.FileOutputStream output = new java.io.FileOutputStream(temp)) {
                output.write(content.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                output.getFD().sync();
            }
            android.system.Os.rename(temp.getAbsolutePath(), SETTINGS_CONFIG.getAbsolutePath());
        } finally {
            temp.delete();
        }
    }

    private static void cleanupLegacySettingsFiles() {
        LEGACY_ADB_ROOT_ENABLED.delete();
        LEGACY_ADB_ROOT_INJECTION.delete();
        LEGACY_ADB_ROOT_OFF_REQUEST.delete();
        LEGACY_KSU_NO_ESCAPE_MARKER.delete();
    }

    private static boolean fileExists(File file) throws IOException {
        try {
            android.system.Os.stat(file.getPath());
            return true;
        } catch (android.system.ErrnoException e) {
            if (e.errno == android.system.OsConstants.ENOENT) return false;
            throw new IOException(e);
        }
    }

    private static Settings readSettings() {
        return readSettings(false);
    }

    private static Settings readSettings(boolean forUpdate) {
        Settings settings;
        try {
            if (fileExists(SETTINGS_CONFIG)) {
                settings = parseSettings(SETTINGS_CONFIG);
                if (settings != null) return settings;
                LOGGER.e("Failed to parse %s; restoring defaults", SETTINGS_CONFIG);
                settings = new Settings();
            } else {
                boolean enabled = fileExists(LEGACY_ADB_ROOT_ENABLED);
                settings = new Settings(
                        enabled,
                        fileExists(LEGACY_ADB_ROOT_INJECTION),
                        enabled ? UUID.randomUUID().toString() : "",
                        fileExists(LEGACY_KSU_NO_ESCAPE_MARKER));
            }
        } catch (IOException e) {
            if (forUpdate) throw new IllegalStateException("Failed to read settings", e);
            LOGGER.w(e, "Failed to read %s", SETTINGS_CONFIG);
            return new Settings();
        }
        try {
            writeSettings(settings);
            cleanupLegacySettingsFiles();
        } catch (IOException | android.system.ErrnoException e) {
            if (forUpdate) throw new IllegalStateException("Failed to initialize settings", e);
            LOGGER.w(e, "Failed to initialize %s", SETTINGS_CONFIG);
        }
        return settings;
    }

    public synchronized int getGlobalSettings() {
        return getGlobalSettings(readSettings());
    }

    private int getGlobalSettings(Settings settings) {
        SuiConfig.PackageEntry entry = findLocked(UID_GLOBAL_SETTINGS);
        int flags = entry != null ? entry.flags & ~FLAG_GLOBAL_SETTINGS_INITIALIZED : FLAG_MONET_DISABLED;
        if (entry == null || (entry.flags & FLAG_GLOBAL_SETTINGS_INITIALIZED) == 0) {
            flags |= FLAG_MONET_DISABLED;
        }
        if (settings.ksuNoEscape) {
            flags |= FLAG_KSU_NO_ESCAPE;
        } else {
            flags &= ~FLAG_KSU_NO_ESCAPE;
        }
        flags &= ~(FLAG_RETIRED_ADB_ROOT_MODE | FLAG_ADB_ROOT_ALWAYS | FLAG_ADB_ROOT_ZN_INJECTION);
        if (settings.adbRootZn) {
            flags |= FLAG_ADB_ROOT_ZN_INJECTION;
        }
        if (settings.adbRootEnabled) {
            flags |= FLAG_ADB_ROOT_ALWAYS;
        }
        return flags;
    }

    public synchronized void setGlobalSettings(int flags) {
        setGlobalSettings(flags, null, readSettings(true));
    }

    private void setGlobalSettings(int flags, @Nullable String adbRootRequest, Settings previous) {
        flags &= ~FLAG_RETIRED_ADB_ROOT_MODE;
        boolean enabled = (flags & FLAG_ADB_ROOT_ALWAYS) != 0;
        boolean zn = (flags & FLAG_ADB_ROOT_ZN_INJECTION) != 0;
        // Old callers have no request token: record one when switching the backend while
        // enabled, or when clearing the flag so confirmation does not treat the change as
        // a fresh install.
        if (adbRootRequest == null && previous.adbRootEnabled && (!enabled || zn != previous.adbRootZn)) {
            adbRootRequest = UUID.randomUUID().toString();
        }
        if (adbRootRequest == null) {
            adbRootRequest = enabled == previous.adbRootEnabled ? previous.adbRootRequest : "";
        }
        Settings next = new Settings(enabled, zn, adbRootRequest, (flags & FLAG_KSU_NO_ESCAPE) != 0);
        if (!next.sameAs(previous)) {
            try {
                writeSettings(next);
            } catch (java.io.IOException | android.system.ErrnoException e) {
                throw new IllegalStateException("Failed to update settings", e);
            }
        }
        update(UID_GLOBAL_SETTINGS, 0xFFFFFFFF, flags | FLAG_GLOBAL_SETTINGS_INITIALIZED);
    }

    @Nullable public synchronized String setAdbRootEnabled(boolean enabled) {
        Settings settings = readSettings(true);
        int current = getGlobalSettings(settings);
        String request = UUID.randomUUID().toString();
        if (settings.adbRootEnabled == enabled) {
            if (!settings.adbRootRequest.isEmpty()
                    && Integer.valueOf(AdbRootConstants.ADB_ROOT_APPLY_ACTIVE)
                            .equals(readAdbRootApplyResult(settings.adbRootRequest))) {
                return null;
            }
        }
        setGlobalSettings(
                enabled ? current | FLAG_ADB_ROOT_ALWAYS : current & ~FLAG_ADB_ROOT_ALWAYS, request, settings);
        return request;
    }

    /**
     * Saves the backend selection. While ADB Root is enabled this becomes a new request so the
     * supervisor switches backend; returns the request token, or null when no apply is needed.
     */
    @Nullable public synchronized String setAdbRootZnInjection(boolean enabled) {
        Settings settings = readSettings(true);
        int current = getGlobalSettings(settings);
        if (((current & FLAG_ADB_ROOT_ZN_INJECTION) != 0) == enabled) return null;
        String request = settings.adbRootEnabled ? UUID.randomUUID().toString() : null;
        setGlobalSettings(
                enabled ? current | FLAG_ADB_ROOT_ZN_INJECTION : current & ~FLAG_ADB_ROOT_ZN_INJECTION,
                request,
                settings);
        return request;
    }

    public synchronized int getAdbRootConfirmedEnabled() {
        Settings settings = readSettings();
        // Missing or unreadable request token cannot confirm any state.
        if (settings.adbRootRequest.isEmpty()) return -1;
        // Only an active status confirms the saved state; "failed" does not confirm the opposite.
        Integer result = readAdbRootApplyResult(settings.adbRootRequest);
        if (Integer.valueOf(AdbRootConstants.ADB_ROOT_APPLY_WAITING).equals(result)) {
            return AdbRootConstants.ADB_ROOT_APPLY_WAITING;
        }
        return Integer.valueOf(AdbRootConstants.ADB_ROOT_APPLY_ACTIVE).equals(result)
                ? (settings.adbRootEnabled ? 1 : 0)
                : -1;
    }

    synchronized boolean isCurrentAdbRootRequest(String request, boolean enabled) {
        Settings settings = readSettings();
        return settings.adbRootEnabled == enabled && request.equals(settings.adbRootRequest);
    }

    @Nullable Integer readAdbRootApplyResult(String request) {
        try (BufferedReader boot = new BufferedReader(new FileReader(BOOT_ID));
                BufferedReader result = new BufferedReader(new FileReader(ADB_ROOT_APPLY_STATUS))) {
            String bootId = boot.readLine();
            if (bootId == null
                    || !"v1".equals(result.readLine())
                    || !request.equals(result.readLine())
                    || !bootId.equals(result.readLine())) return null;
            String status = result.readLine();
            if (result.readLine() != null) return null;
            if ("active".equals(status)) return AdbRootConstants.ADB_ROOT_APPLY_ACTIVE;
            if ("failed".equals(status)) return AdbRootConstants.ADB_ROOT_APPLY_FAILED;
            if ("waiting_adb".equals(status)) return AdbRootConstants.ADB_ROOT_APPLY_WAITING;
        } catch (IOException ignored) {
        }
        return null;
    }

    public synchronized boolean updateGlobalSettings(int mask, int value) {
        Settings settings = readSettings(true);
        int current = getGlobalSettings(settings);
        int updated = (current & ~mask) | (value & mask);
        if (current == updated) return false;
        setGlobalSettings(updated, null, settings);
        return true;
    }

    private SuiConfig.PackageEntry findLocked(int uid) {
        return packageIndex.get(uid);
    }

    @Nullable public SuiConfig.PackageEntry findExplicit(int uid) {
        synchronized (this) {
            return findLocked(uid);
        }
    }

    @Nullable public SuiConfig.PackageEntry find(int uid) {
        synchronized (this) {
            if (uid == 0 || uid == 1000) {
                return new SuiConfig.PackageEntry(uid, SuiConfig.FLAG_ALLOWED);
            }
            SuiConfig.PackageEntry entry = findLocked(uid);
            if (uid == DEFAULT_UID) {
                return entry;
            }
            if (entry != null && entry.flags != 0) {
                LOGGER.d("SuiConfigManager: Found explicit flags for uid %d: %d", uid, entry.flags);
                return entry;
            }
            SuiConfig.PackageEntry defaultEntry = findLocked(DEFAULT_UID);
            if (defaultEntry == null || defaultEntry.flags == 0) {
                return null;
            }
            LOGGER.d("SuiConfigManager: Using DEFAULT flags for uid %d. Flags: %d", uid, defaultEntry.flags);
            return new SuiConfig.PackageEntry(uid, defaultEntry.flags);
        }
    }

    @Override
    public void update(int uid, List<String> packages, int mask, int values) {
        update(uid, mask, values);
    }

    public void update(int uid, int mask, int values) {
        LOGGER.i("SuiConfigManager: update uid=" + uid + " mask=" + mask + " val=" + values);
        boolean needRemove = false;
        boolean needUpdate = false;
        int finalFlags = 0;

        synchronized (this) {
            SuiConfig.PackageEntry entry = findLocked(uid);
            if (entry == null) {
                int newValue = mask & values;
                if (newValue == 0) {
                    return;
                }
                entry = new SuiConfig.PackageEntry(uid, newValue);
                config.packages.add(entry);
                packageIndex.put(uid, entry);
                invalidateUidCacheLocked();
                needUpdate = true;
                finalFlags = newValue;
                LOGGER.i("SuiConfigManager: Added new entry for uid " + uid);
            } else {
                int newValue = (entry.flags & ~mask) | (mask & values);
                if (newValue == entry.flags) {
                    return;
                }
                if (newValue == 0) {
                    config.packages.remove(entry);
                    packageIndex.remove(uid);
                    invalidateUidCacheLocked();
                    needRemove = true;
                    LOGGER.i("SuiConfigManager: Removed entry for uid " + uid);
                } else {
                    entry.flags = newValue;
                    invalidateUidCacheLocked();
                    needUpdate = true;
                    finalFlags = newValue;
                    LOGGER.i("SuiConfigManager: Updated entry for uid " + uid);
                }
            }
        }
        if (needRemove) {
            if (!SuiService.isShellMode()) SuiDatabase.removeUid(uid);
        } else if (needUpdate) {
            if (!SuiService.isShellMode()) SuiDatabase.updateUid(uid, finalFlags);
        }
        scheduleSyncUidsToShellFile();
    }

    @Override
    public void remove(int uid) {
        boolean needRemove = false;
        synchronized (this) {
            SuiConfig.PackageEntry entry = findLocked(uid);
            if (entry != null) {
                config.packages.remove(entry);
                packageIndex.remove(uid);
                invalidateUidCacheLocked();
                needRemove = true;
            }
        }
        if (needRemove) {
            if (!SuiService.isShellMode()) SuiDatabase.removeUid(uid);
        }
        scheduleSyncUidsToShellFile();
    }

    public boolean isHidden(int uid) {
        SuiConfig.PackageEntry entry = find(uid);
        if (entry == null) {
            return false;
        }
        return (entry.flags & SuiConfig.FLAG_HIDDEN) != 0;
    }

    public int getDefaultPermissionFlags() {
        synchronized (this) {
            SuiConfig.PackageEntry entry = findLocked(DEFAULT_UID);
            if (entry == null) {
                return 0;
            }
            return entry.flags & SuiConfig.MASK_PERMISSION;
        }
    }

    public void setDefaultPermissionFlags(int flags) {
        LOGGER.i("SuiConfigManager: Setting default permission flags: " + flags);
        int value = flags & SuiConfig.MASK_PERMISSION;
        if (value == 0) {
            remove(DEFAULT_UID);
        } else {
            update(DEFAULT_UID, SuiConfig.MASK_PERMISSION, value);
        }
    }

    private int[] buildUidsByFlagLocked(int flag) {
        List<Integer> uids = new ArrayList<>();
        for (SuiConfig.PackageEntry entry : config.packages) {
            boolean routableUid = entry.uid >= 10000
                    || (flag == SuiConfig.FLAG_ALLOWED_SHELL
                            && entry.uid == rikka.sui.util.BridgeConstants.SERVER_UID_SHELL);
            if (routableUid && (entry.flags & flag) != 0) {
                uids.add(entry.uid);
            }
        }
        int[] res = new int[uids.size()];
        for (int i = 0; i < uids.size(); i++) {
            res[i] = uids.get(i);
        }
        return res;
    }

    private int[] getUidsByFlagLocked(int flag) {
        if (flag == SuiConfig.FLAG_HIDDEN) {
            if (hiddenUidsCache == null) hiddenUidsCache = buildUidsByFlagLocked(flag);
            return hiddenUidsCache.clone();
        }
        if (flag == SuiConfig.FLAG_ALLOWED) {
            if (rootUidsCache == null) rootUidsCache = buildUidsByFlagLocked(flag);
            return rootUidsCache.clone();
        }
        if (flag == SuiConfig.FLAG_DENIED) {
            if (deniedUidsCache == null) deniedUidsCache = buildUidsByFlagLocked(flag);
            return deniedUidsCache.clone();
        }
        if (flag == SuiConfig.FLAG_ALLOWED_SHELL) {
            if (shellUidsCache == null) shellUidsCache = buildUidsByFlagLocked(flag);
            return shellUidsCache.clone();
        }
        return new int[0];
    }

    public int[] getHiddenUids() {
        synchronized (this) {
            return getUidsByFlagLocked(SuiConfig.FLAG_HIDDEN);
        }
    }

    public int[] getRootUids() {
        synchronized (this) {
            return getUidsByFlagLocked(SuiConfig.FLAG_ALLOWED);
        }
    }

    public int[] getDeniedUids() {
        synchronized (this) {
            return getUidsByFlagLocked(SuiConfig.FLAG_DENIED);
        }
    }

    public int[] getShellUids() {
        synchronized (this) {
            return getUidsByFlagLocked(SuiConfig.FLAG_ALLOWED_SHELL);
        }
    }

    private static String readLegacyShortcutToken() throws IOException {
        if (!fileExists(LEGACY_SHORTCUT_TOKEN)) return null;
        try (BufferedReader reader = new BufferedReader(new FileReader(LEGACY_SHORTCUT_TOKEN))) {
            String token = reader.readLine();
            return token != null && !token.isEmpty() ? token : null;
        }
    }

    @Nullable public synchronized String getShortcutToken() {
        if (shortcutToken != null) {
            return shortcutToken;
        }

        String token = SuiDatabase.getMetadata(SHORTCUT_TOKEN_KEY);
        boolean migrated = false;
        if (token == null || token.isEmpty()) {
            String legacy;
            try {
                legacy = readLegacyShortcutToken();
            } catch (IOException e) {
                LOGGER.w(e, "Failed to read legacy shortcut token");
                return null;
            }
            String candidate = legacy != null ? legacy : UUID.randomUUID().toString();
            SuiDatabase.putMetadataIfMissingOrEmpty(SHORTCUT_TOKEN_KEY, candidate);
            token = SuiDatabase.getMetadata(SHORTCUT_TOKEN_KEY);
            if (token == null || token.isEmpty()) {
                LOGGER.e("Failed to read shortcut token from database");
                return null;
            }
            migrated = legacy != null && token.equals(legacy);
        }
        if (migrated) {
            LOGGER.i("Migrated shortcut token to database");
        }
        if (LEGACY_SHORTCUT_TOKEN.exists()) LEGACY_SHORTCUT_TOKEN.delete();
        shortcutToken = token;
        return shortcutToken;
    }
}

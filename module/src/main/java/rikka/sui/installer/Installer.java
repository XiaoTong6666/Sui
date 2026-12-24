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

package rikka.sui.installer;

import android.content.Context;
import android.os.Looper;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import rikka.sui.server.ServerConstants;
import rikka.sui.util.Log;
import rikka.sui.util.SystemPackages;
import rikka.sui.util.SystemPackages.PackageSet;
import rikka.sui.util.SystemPackages.SystemPackage;

public class Installer {

    private static final int PACKAGE_INFO_RETRY_COUNT = 120;

    private static void info(String message) {
        // The installer also runs from a native supervisor with stdio closed.
        // Keep stdout for module installation and logcat for runtime diagnosis.
        System.out.println(message);
        Log.i("Installer", message);
    }

    private static void savePackagesToFile(String directory, SystemPackage systemUi, SystemPackage settings)
            throws IOException {
        info("- SystemUI: packageName=" + systemUi.packageName + ", uid=" + systemUi.uid + ", processName="
                + systemUi.processName);
        info("- Settings: packageName=" + settings.packageName + ", uid=" + settings.uid + ", processName="
                + settings.processName);

        File dir = new File(directory);
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IOException("Can't create " + dir);
        }
        File file = new File(dir, SystemPackages.PACKAGES_FILE);
        File temporaryFile = new File(dir, SystemPackages.PACKAGES_FILE + ".new." + android.os.Process.myPid());
        if (temporaryFile.exists() && !temporaryFile.delete()) {
            throw new IOException("Can't delete " + temporaryFile);
        }

        try {
            try (FileWriter writer = new FileWriter(temporaryFile)) {
                writer.write(SystemPackages.formatPackages(systemUi, settings));
            }
            android.system.Os.chmod(temporaryFile.getAbsolutePath(), 0600);
            PackageSet saved = SystemPackages.readPackages(temporaryFile);
            if (saved == null
                    || !systemUi.packageName.equals(saved.systemUi.packageName)
                    || systemUi.uid != saved.systemUi.uid
                    || !systemUi.processName.equals(saved.systemUi.processName)
                    || !settings.packageName.equals(saved.settings.packageName)
                    || settings.uid != saved.settings.uid
                    || !settings.processName.equals(saved.settings.processName)) {
                throw new IOException("Invalid package metadata in " + temporaryFile);
            }
            if (!temporaryFile.renameTo(file)) {
                throw new IOException("Can't replace " + file);
            }
        } catch (android.system.ErrnoException e) {
            throw new IOException("Can't chmod " + temporaryFile, e);
        } finally {
            temporaryFile.delete();
        }
    }

    private static SystemPackage[] resolvePackages(Context context) throws InterruptedException {
        SystemPackage systemUi = null;
        SystemPackage settings = null;

        for (int attempt = 0; attempt < PACKAGE_INFO_RETRY_COUNT; ++attempt) {
            if (systemUi == null) {
                systemUi = SystemPackages.resolveSystemUi(context);
            }
            if (settings == null) {
                settings = SystemPackages.resolveSettings(context);
            }
            if (systemUi != null && settings != null) {
                break;
            }

            if (attempt == 0 || (attempt + 1) % 10 == 0) {
                info("- Waiting for PackageManager (" + (attempt + 1) + "/" + PACKAGE_INFO_RETRY_COUNT + ")");
            }
            Thread.sleep(1000);
        }

        return new SystemPackage[] {systemUi, settings};
    }

    @SuppressWarnings("deprecation")
    public static void main(String[] args) throws IOException, InterruptedException {
        info("- AppProcess: main");

        if (Looper.getMainLooper() == null) {
            Looper.prepareMainLooper();
        }
        Context context = SystemPackages.createSystemContext();
        SystemPackage[] packages = resolvePackages(context);

        if (packages[0] == null || packages[1] == null) {
            info("! PackageManager did not resolve all required packages");
            System.exit(1);
            return;
        }

        String directory = args.length > 0 ? args[0] : ServerConstants.DATA_DIR;
        savePackagesToFile(directory, packages[0], packages[1]);
        info("- AppProcess: exit");
    }
}

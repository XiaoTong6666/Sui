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
 * Copyright (c) 2026 Sui Contributors
 */

package rikka.sui.util;

import android.annotation.SuppressLint;
import android.database.DatabaseErrorHandler;
import android.database.sqlite.SQLiteDatabase;
import android.os.Build;
import java.io.File;

public class SQLiteDataBaseRemoteCompat {

    private static final String TAG = "SQLiteDataBaseRemoteCompat";

    @SuppressLint("WrongConstant")
    public static SQLiteDatabase openDatabase(String path) {
        // Keep corrupt files for Sui's database recovery on every supported Android version.
        DatabaseErrorHandler errorHandler = database -> Log.w(TAG, "database corrupted");

        int openFlags = SQLiteDatabase.OPEN_READWRITE
                | SQLiteDatabase.CREATE_IF_NECESSARY
                | SQLiteDatabase.NO_LOCALIZED_COLLATORS
                | SQLiteDatabase.ENABLE_WRITE_AHEAD_LOGGING;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            SQLiteDatabase.OpenParams.Builder params = new SQLiteDatabase.OpenParams.Builder()
                    .addOpenFlags(openFlags)
                    .setErrorHandler(errorHandler);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                params.setSynchronousMode("NORMAL");
            }
            return SQLiteDatabase.openDatabase(new File(path), params.build());
        }
        return SQLiteDatabase.openDatabase(path, null, openFlags, errorHandler);
    }
}

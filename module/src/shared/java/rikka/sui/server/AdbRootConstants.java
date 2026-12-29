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
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Sui. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2021-2026 Sui Contributors
 */

package rikka.sui.server;

public final class AdbRootConstants {

    public static final int BINDER_TRANSACTION_setAdbRootEnabled = 10014;
    public static final int BINDER_TRANSACTION_getAdbRootConfirmedEnabled = 10015;
    public static final int BINDER_TRANSACTION_setAdbRootZnInjection = 10016;
    public static final String ADB_ROOT_RESULT_DESCRIPTOR = "rikka.sui.IAdbRootApplyResult";
    // A separate callback transaction keeps older clients from treating waiting as success.
    public static final int BINDER_TRANSACTION_adbRootWaiting = 2;
    public static final int ADB_ROOT_APPLY_FAILED = 0;
    public static final int ADB_ROOT_APPLY_ACTIVE = 1;
    public static final int ADB_ROOT_APPLY_WAITING = 2;

    private AdbRootConstants() {}
}

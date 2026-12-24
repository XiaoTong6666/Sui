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

#pragma once

#define SUI_DATA_DIR "/data/adb/sui"
#define SUI_PACKAGES_FILE SUI_DATA_DIR "/packages"
#define SUI_SETTINGS_CONF SUI_DATA_DIR "/settings.conf"
#define SUI_ADB_ROOT_APPLY_STATUS SUI_DATA_DIR "/adb_root_apply_status"
#define SUI_SYSTEM_SERVER_ZYGISK_MARKER SUI_DATA_DIR "/system_server_zygisk"
#define SUI_INSTALL_BOOT_ID SUI_DATA_DIR "/install_boot_id"
#define SUI_SECLABEL_FILE SUI_DATA_DIR "/seclabel"
#define SUI_ADBD_SETUP_LOCK SUI_DATA_DIR "/adbd_setup.lock"
#define SUI_LOGCAT_LOCK SUI_DATA_DIR "/logcat.lock"
#define SUI_APEX_REVOKE_PENDING SUI_DATA_DIR "/adbd_apex_revoke_pending"

#define MANAGER_APPLICATION_INFO "system_ui"
#define SETTINGS_APPLICATION_INFO "settings"

#define DEX_NAME "sui.dex"
#define SYSTEM_PROCESS_CLASSNAME "rikka/sui/systemserver/SystemProcess"
#define MANAGER_PROCESS_CLASSNAME "rikka/sui/manager/ManagerProcess"
#define SETTINGS_PROCESS_CLASSNAME "rikka/sui/settings/SettingsProcess"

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

#define SUI_LOG_COMPONENT "AdbRoot"
#include "adb_root.hpp"
#include "adb_root_apex.h"
#include <sys/sysmacros.h>

namespace {
constexpr auto kApexBin = "/apex/com.android.adbd/bin";
constexpr auto kApexAdbd = "/apex/com.android.adbd/bin/adbd";
constexpr auto kApexBackup = "/apex/com.android.adbd/bin/adbd_real";
#ifdef __LP64__
constexpr auto kLib = "lib64";
constexpr auto kApexLib = "/apex/com.android.adbd/lib64";
constexpr auto kSystemPreload = "/system/lib64/libsui_adbd_preload.so";
#else
constexpr auto kLib = "lib";
constexpr auto kApexLib = "/apex/com.android.adbd/lib";
constexpr auto kSystemPreload = "/system/lib/libsui_adbd_preload.so";
#endif

AdbdApexMounts inspect_mounts(bool& bin, bool& lib) {
    char target[PATH_MAX];
    if (!build_path(target, sizeof(target), "%s/libsui_adbd_preload.so", kApexLib))
        return AdbdApexMounts::Unknown;
    bin = access(kApexBackup, F_OK) == 0;
    lib = access(target, F_OK) == 0;
    return bin || lib ? AdbdApexMounts::Owned : AdbdApexMounts::Absent;
}
}  // namespace

AdbdApexMounts inspect_adbd_apex_mounts() {
    bool bin = false, lib = false;
    return inspect_mounts(bin, lib);
}

bool detach_adbd_apex_mounts() {
    bool bin = false, lib = false;
    if (inspect_mounts(bin, lib) == AdbdApexMounts::Unknown)
        return false;
    // Expose stock adbd first; if init restarts it between the two unmounts,
    // the remaining lib overlay still contains the original dependencies.
    if (bin && umount2(kApexBin, MNT_DETACH) != 0) {
        PLOGE("detach %s", kApexBin);
        return false;
    }
    if (lib && umount2(kApexLib, MNT_DETACH) != 0) {
        PLOGE("detach %s", kApexLib);
        return false;
    }
    return adbd_apex_mounts_stock();
}

bool adbd_apex_mounts_stock() {
    char apex[PATH_MAX], original[PATH_MAX];
    return find_active_versioned_adbd_apex(apex, sizeof(apex)) &&
           build_path(original, sizeof(original), "%s/bin", apex) &&
           same_file_identity(kApexBin, original) &&
           build_path(original, sizeof(original), "%s/%s", apex, kLib) &&
           same_file_identity(kApexLib, original) &&
           build_path(original, sizeof(original), "%s/bin/adbd", apex) &&
           same_file_identity(kApexAdbd, original);
}

bool adbd_apex_running_stock(pid_t pid) {
    char apex[PATH_MAX], original[PATH_MAX], executable[64];
    return pid > 0 && find_active_versioned_adbd_apex(apex, sizeof(apex)) &&
           build_path(original, sizeof(original), "%s/bin/adbd", apex) &&
           build_path(executable, sizeof(executable), "/proc/%ld/exe", static_cast<long>(pid)) &&
           same_file_identity(executable, original);
}

int run_adb_root_main(int argc, char** argv) {
    return adb_root_main(argc, argv);
}

int prepare_adb_root_main(int argc, char** argv, bool* already_prepared) {
    return adb_root_main(argc, argv, already_prepared);
}

bool adbd_running_from_backup(pid_t pid, bool apex_only, bool require_preload) {
    char path[PATH_MAX];
    if (pid <= 0 || !build_path(path, sizeof(path), "/proc/%ld/exe", static_cast<long>(pid)))
        return false;
    const bool apex = same_file_identity(path, kApexBackup);
    if (!apex && (apex_only || !same_file_identity(path, "/system/bin/adbd_real")))
        return false;
    if (!require_preload)
        return true;

    if (apex && !build_path(path, sizeof(path), "%s/libsui_adbd_preload.so", kApexLib))
        return false;
    struct stat preload{};
    if (stat(apex ? path : kSystemPreload, &preload) != 0 ||
        !build_path(path, sizeof(path), "/proc/%ld/maps", static_cast<long>(pid)))
        return false;
    FILE* maps = fopen(path, "re");
    if (!maps)
        return false;
    char* line = nullptr;
    size_t capacity = 0;
    bool mapped = false;
    while (getline(&line, &capacity, maps) >= 0) {
        char permissions[5]{};
        unsigned int dev_major = 0, dev_minor = 0;
        uintmax_t inode = 0;
        if (sscanf(line, "%*s %4s %*s %x:%x %" SCNuMAX, permissions, &dev_major, &dev_minor,
                   &inode) == 4 &&
            permissions[2] == 'x' && dev_major == major(preload.st_dev) &&
            dev_minor == minor(preload.st_dev) && inode == preload.st_ino) {
            mapped = true;
            break;
        }
    }
    free(line);
    fclose(maps);
    return mapped;
}

bool adbd_apex_running_from_backup() {
    char value[PROP_VALUE_MAX]{};
    if (__system_property_get("init.svc_debug_pid.adbd", value) <= 0)
        return false;
    char* end = nullptr;
    long pid = strtol(value, &end, 10);
    if (!end || *end || pid <= 0)
        return false;
    char executable[64];
    return build_path(executable, sizeof(executable), "/proc/%ld/exe", pid) &&
           same_file_identity(executable, "/apex/com.android.adbd/bin/adbd_real");
}

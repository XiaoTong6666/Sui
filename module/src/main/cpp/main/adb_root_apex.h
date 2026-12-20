#pragma once

#include <sys/types.h>

enum class AdbdApexMounts { Absent, Owned, Unknown };

AdbdApexMounts inspect_adbd_apex_mounts();
bool detach_adbd_apex_mounts();
bool adbd_apex_mounts_stock();
bool adbd_apex_running_stock(pid_t pid);

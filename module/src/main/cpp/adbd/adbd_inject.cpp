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

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <sys/auxv.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#define SUI_LOG_COMPONENT "Adbd"
#include <logging.h>
#include <time.h>
#include <initializer_list>
#include <adbd_control_protocol.h>
#include <adbd_inject_protocol.hpp>

#include <zygisk_next_api.h>

namespace {

constexpr char kDefaultRootLabel[] = "u:r:su:s0";
constexpr char kAdbdLabel[] = "u:r:adbd:s0";

using Setcon = int (*)(const char*);
using Debuggable = int (*)();
using PropertyGet = int (*)(const char*, char*, const char*);

Setcon original_selinux_android_setcon = nullptr;
Setcon original_setcon = nullptr;
Debuggable original_debuggable = nullptr;
PropertyGet original_property_get = nullptr;
char root_label[sui::adbd::control::kRootLabelSize]{};
sui::adbd::Protocol protocol;

uint64_t StartToken() {
    timespec ts{};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + ts.tv_nsec;
}

const uint64_t attempt_token = StartToken();

void Report(const char* event) {
    const uint64_t snapshot = protocol.Snapshot();
    LOGI("adbd injection: pid=%d token=%llu event=%s state=%u reason=%u", getpid(),
         static_cast<unsigned long long>(attempt_token), event,
         static_cast<unsigned>(snapshot & 0xffffffffU), static_cast<unsigned>(snapshot >> 32));
}

int SetSocketLabel(const char* label) {
    using SetSockcreate = int (*)(const char*);
    auto* original = reinterpret_cast<SetSockcreate>(dlsym(RTLD_DEFAULT, "setsockcreatecon_raw"));
    if (!original) {
        original = reinterpret_cast<SetSockcreate>(dlsym(RTLD_DEFAULT, "setsockcreatecon"));
    }
    if (!original) {
        errno = ENOSYS;
        return -1;
    }
    return original(label);
}

int CallSetcon(Setcon original, const char* context) {
    if (!original) {
        errno = ENOSYS;
        return -1;
    }
    // Preserve unrelated transitions, including trade-in mode.
    const bool root_transition =
        protocol.Active() && context &&
        (strcmp(context, kDefaultRootLabel) == 0 || strcmp(context, root_label) == 0);
    const bool redirect = root_transition && strcmp(context, root_label) != 0;
    int result = original(redirect ? root_label : context);
    int saved_errno = errno;
    if (result == 0 && root_transition && strcmp(context, kAdbdLabel) != 0 &&
        SetSocketLabel(kAdbdLabel) != 0) {
        PLOGE("adbd injection: restore socket label");
        return -1;
    }
    errno = saved_errno;
    return result;
}

int HookSelinuxAndroidSetcon(const char* context) {
    return CallSetcon(original_selinux_android_setcon, context);
}

int HookSetcon(const char* context) {
    return CallSetcon(original_setcon, context);
}

int HookDebuggable() {
    return protocol.Active() ? 1 : (original_debuggable ? original_debuggable() : 0);
}

int HookPropertyGet(const char* key, char* value, const char* default_value) {
    if (protocol.Active() && key && value && strcmp(key, "ro.debuggable") == 0) {
        strcpy(value, "1");
        return 1;
    }
    return original_property_get ? original_property_get(key, value, default_value) : -1;
}

struct MainImage {
    const void* program_headers;
    void* base = nullptr;
};

int LocateMainExecutable(dl_phdr_info* info, size_t, void* opaque) {
    auto* main = static_cast<MainImage*>(opaque);
    // Match the main ELF using AT_PHDR.
    if (info->dlpi_phdr == main->program_headers ||
        (info->dlpi_name && info->dlpi_name[0] == '\0')) {
        main->base = reinterpret_cast<void*>(info->dlpi_addr);
        return 1;
    }
    return 0;
}

bool ReadSelfStartTime(uint64_t& result) {
    char stat[4096];
    const int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t bytes;
    do {
        bytes = read(fd, stat, sizeof(stat) - 1);
    } while (bytes < 0 && errno == EINTR);
    close(fd);
    if (bytes <= 0 || static_cast<size_t>(bytes) == sizeof(stat) - 1)
        return false;
    stat[bytes] = '\0';
    const char* next = strrchr(stat, ')');
    if (!next)
        return false;
    ++next;
    for (int field = 3; field < 22; ++field) {
        next += strspn(next, " ");
        next = strchr(next, ' ');
        if (!next)
            return false;
    }
    next += strspn(next, " ");
    char* end = nullptr;
    errno = 0;
    const unsigned long long value = strtoull(next, &end, 10);
    if (errno || end == next || (*end != ' ' && *end != '\0'))
        return false;
    result = value;
    return true;
}

bool ValidRootLabel(const char* label, size_t size) {
    const size_t length = strnlen(label, size);
    return length > 7 && strncmp(label, "u:r:", 4) == 0 && length < size &&
           strcmp(label + length - 3, ":s0") == 0;
}

int ConnectSupervisor(sui::adbd::control::Policy& policy) {
    const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    const auto fail = [fd](const char* stage, int error = 0) {
        LOGW("ZN control: %s failed (errno=%d)", stage, error);
        if (fd >= 0)
            close(fd);
        return -1;
    };
    if (fd < 0)
        return fail("socket", errno);
    timeval timeout{3, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0)
        return fail("socket timeouts", errno);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    constexpr size_t name_length = sizeof(sui::adbd::control::kSocketName) - 1;
    static_assert(name_length + 1 <= sizeof(address.sun_path));
    memcpy(address.sun_path + 1, sui::adbd::control::kSocketName, name_length);
    const auto address_length =
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + name_length);
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), address_length) != 0)
        return fail("connect", errno);

    ucred credentials{};
    socklen_t credentials_length = sizeof(credentials);
    char peer_context[sui::adbd::control::kRootLabelSize]{};
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &credentials_length) != 0)
        return fail("SO_PEERCRED", errno);
    if (credentials_length != sizeof(credentials) || credentials.uid != 0)
        return fail("peer credentials");
    errno = 0;
    if (!sui::adbd::control::ReadPeerContext(fd, peer_context, sizeof(peer_context)))
        return fail("SO_PEERSEC", errno);

    sui::adbd::control::Hello hello;
    hello.nonce = attempt_token;
    if (!ReadSelfStartTime(hello.start_time))
        return fail("read process start time");
    errno = 0;
    if (!sui::adbd::control::SendPacket(fd, hello))
        return fail("send HELLO", errno);
    errno = 0;
    if (!sui::adbd::control::ReceivePacket(fd, policy))
        return fail("receive POLICY", errno);
    if (!sui::adbd::control::ValidHeader(policy.header, sui::adbd::control::MessageType::Policy) ||
        policy.nonce != hello.nonce)
        return fail("validate POLICY header");
    if (!ValidRootLabel(policy.root_label, sizeof(policy.root_label)) ||
        strcmp(peer_context, policy.root_label) != 0)
        return fail("validate POLICY label");
    return fd;
}

void SendReady(int fd, const sui::adbd::control::Policy& policy,
               sui::adbd::control::ReadyResult result) {
    sui::adbd::control::Ready ready;
    ready.nonce = policy.nonce;
    ready.generation = policy.generation;
    ready.result = result;
    ready.failure = static_cast<uint32_t>(protocol.GetFailure());
    sui::adbd::control::SendPacket(fd, ready);
}

struct HookRegistration {
    const char* symbol = nullptr;
    void* original = nullptr;
};

void OnModuleLoaded(void*, const ZygiskNextAPI* api) {
    if (!protocol.AcceptApi(zn_module.target_api_version, true)) {
        Report("rejected-api-or-duplicate");
        return;
    }
    if (!protocol.Loaded(api != nullptr && api->pltHook != nullptr)) {
        Report("missing-required-interface");
        return;
    }
    Report("api-compatible-and-module-loaded");
    if (!protocol.Begin()) {
        Report("duplicate-initialization");
        return;
    }
    Report("initializing");
    sui::adbd::control::Policy policy;
    const int control = ConnectSupervisor(policy);
    if (control < 0) {
        protocol.Deny();
        Report("supervisor-unavailable");
        return;
    }
    if (policy.decision != sui::adbd::control::Decision::Allow) {
        protocol.Deny();
        SendReady(control, policy, sui::adbd::control::ReadyResult::NoHooks);
        close(control);
        Report("policy-denied");
        return;
    }
    memcpy(root_label, policy.root_label, sizeof(root_label));

    MainImage main{reinterpret_cast<void*>(getauxval(AT_PHDR))};
    dl_iterate_phdr(LocateMainExecutable, &main);
    if (!main.base) {
        protocol.Fail(sui::adbd::Failure::MissingExecutable);
        SendReady(control, policy, sui::adbd::control::ReadyResult::HookFailed);
        close(control);
        Report("missing-executable");
        return;
    }

    HookRegistration context{}, debug{};
    auto install = [&](const char* symbol, void* handler, void** original,
                       HookRegistration& record) -> bool {
        *original = nullptr;
        if (api->pltHook(main.base, symbol, handler, original) != ZN_SUCCESS || !*original)
            return false;
        record = {symbol, *original};
        return true;
    };

    const bool context_ok =
        install("selinux_android_setcon", reinterpret_cast<void*>(HookSelinuxAndroidSetcon),
                reinterpret_cast<void**>(&original_selinux_android_setcon), context) ||
        install("setcon", reinterpret_cast<void*>(HookSetcon),
                reinterpret_cast<void**>(&original_setcon), context);
    const bool debug_ok =
        install("__android_log_is_debuggable", reinterpret_cast<void*>(HookDebuggable),
                reinterpret_cast<void**>(&original_debuggable), debug) ||
        install("property_get", reinterpret_cast<void*>(HookPropertyGet),
                reinterpret_cast<void**>(&original_property_get), debug);

    if (!context_ok || !debug_ok) {
        bool rollback_ok = true;
        for (const auto& hook : std::initializer_list<HookRegistration>{context, debug}) {
            if (hook.symbol &&
                api->pltHook(main.base, hook.symbol, hook.original, nullptr) != ZN_SUCCESS) {
                rollback_ok = false;
            }
        }
        protocol.Fail(rollback_ok ? sui::adbd::Failure::HookFailure
                                  : sui::adbd::Failure::RollbackFailure);
        SendReady(control, policy, sui::adbd::control::ReadyResult::HookFailed);
        close(control);
        Report(rollback_ok ? "hook-install-failed" : "hook-rollback-failed");
        return;
    }

    // Only fully initialized hooks become active.
    if (!protocol.Complete()) {
        SendReady(control, policy, sui::adbd::control::ReadyResult::HookFailed);
        close(control);
        Report("initialization-cancelled");
        return;
    }
    SendReady(control, policy, sui::adbd::control::ReadyResult::HooksInstalled);
    close(control);
    Report("initialized");
}

}  // namespace

extern "C" __attribute__((visibility("default"), used)) ZygiskNextModule zn_module = {
    ZYGISK_NEXT_API_VERSION,
    OnModuleLoaded,
};

extern "C" __attribute__((visibility("default"), used)) uint32_t sui_adbd_inject_state() {
    return static_cast<uint32_t>(protocol.GetState());
}

extern "C" __attribute__((visibility("default"), used)) uint32_t sui_adbd_inject_failure() {
    return static_cast<uint32_t>(protocol.GetFailure());
}

extern "C" __attribute__((visibility("default"), used)) uint64_t sui_adbd_inject_attempt_token() {
    return attempt_token;
}

extern "C" __attribute__((visibility("default"), used)) uint64_t sui_adbd_inject_snapshot() {
    return protocol.Snapshot();
}

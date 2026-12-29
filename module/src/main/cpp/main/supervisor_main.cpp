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
 * Copyright (c) 2021-2026 Sui Contributors
 */

#define SUI_LOG_COMPONENT "Supervisor"
#include <logging.h>
#include <config.h>
#include <settings_file.h>
#include <misc.h>
#include <private/ScopedFd.h>
#include <selinux.h>
#include <legacy_dex_runtime.h>
#include <adbd_boot_marker.h>
#include <adbd_control_protocol.h>
#include "adb_root_apex.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/system_properties.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

int prepare_adb_root_main(int argc, char** argv, bool* already_prepared);
bool adbd_running_from_backup(pid_t pid, bool apex_only, bool require_preload);
int sui_logcat_main(int argc, char** argv);

namespace {

volatile sig_atomic_t stopping = 0;
using Clock = std::chrono::steady_clock;
constexpr auto kPairStartupTimeout = std::chrono::seconds(120);
constexpr auto kStopTimeout = std::chrono::seconds(30);
constexpr auto kTakeoverLogInterval = std::chrono::seconds(30);

void OnSignal(int) {
    stopping = 1;
}

bool EnsureDirectory(const std::string& path, mode_t mode, uid_t uid, gid_t gid) {
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0 && (errno != ENOENT || mkdir(path.c_str(), mode) != 0))
        return false;
    if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
        return false;
    return chown(path.c_str(), uid, gid) == 0 && chmod(path.c_str(), mode) == 0;
}

struct Metadata {
    std::string package;
    uid_t uid = static_cast<uid_t>(-1);
    std::string process;
    bool valid = false;
};

bool ParseMetadataEntry(const std::vector<std::string>& lines, size_t offset, Metadata& meta) {
    if (offset + 2 >= lines.size())
        return false;
    const std::string& package = lines[offset];
    const std::string& uid_text = lines[offset + 1];
    const std::string& process = lines[offset + 2];
    if (package.empty() || process.empty() || uid_text.empty())
        return false;
    for (char c : uid_text)
        if (c < '0' || c > '9')
            return false;
    char* end = nullptr;
    errno = 0;
    unsigned long uid = strtoul(uid_text.c_str(), &end, 10);
    if (errno || !end || *end || uid > 999999)
        return false;
    meta = Metadata{package, static_cast<uid_t>(uid), process, true};
    return true;
}

bool ReadPackagesMetadata(const char* path, Metadata& ui, Metadata& settings) {
    const std::string content = read_small_file(path);
    if (content.empty())
        return false;
    const auto lines = SplitSettingsLines(content);
    if (lines.size() != 9 || lines[0] != "v1" || lines[1] != MANAGER_APPLICATION_INFO ||
        lines[5] != SETTINGS_APPLICATION_INFO)
        return false;
    Metadata new_ui, new_settings;
    if (!ParseMetadataEntry(lines, 2, new_ui) || !ParseMetadataEntry(lines, 6, new_settings))
        return false;
    ui = new_ui;
    settings = new_settings;
    return true;
}

bool SameMetadata(const Metadata& lhs, const Metadata& rhs) {
    return lhs.valid && rhs.valid && lhs.package == rhs.package && lhs.uid == rhs.uid &&
           lhs.process == rhs.process;
}

struct Process {
    pid_t pid = -1;
    uid_t uid = static_cast<uid_t>(-1);
    std::string name;
    std::string start_time;
};

struct ProcessTarget {
    std::string name;
    uid_t uid;
};

Process InspectProcess(pid_t pid, std::initializer_list<ProcessTarget> targets) {
    Process result;
    const std::string base = "/proc/" + std::to_string(pid);
    const std::string cmdline = read_small_file(base + "/cmdline");
    if (cmdline.empty())
        return result;
    result.name = cmdline.substr(0, cmdline.find('\0'));
    if (std::none_of(targets.begin(), targets.end(),
                     [&](const auto& target) { return target.name == result.name; }))
        return result;
    const std::string status = read_small_file(base + "/status");
    const size_t index = status.find("Uid:");
    unsigned real_uid = 0;
    if (index == std::string::npos || sscanf(status.c_str() + index, "Uid: %u", &real_uid) != 1)
        return result;
    result.uid = static_cast<uid_t>(real_uid);
    if (std::none_of(targets.begin(), targets.end(), [&](const auto& target) {
            return target.name == result.name && target.uid == result.uid;
        }))
        return result;
    result.start_time = read_proc_start_time(pid);
    if (!result.start_time.empty())
        result.pid = pid;
    return result;
}

bool FindProcesses(std::initializer_list<ProcessTarget> targets, std::vector<Process>& matches) {
    return foreach_proc([&](pid_t pid) {
        auto process = InspectProcess(pid, targets);
        if (process.pid > 0)
            matches.push_back(std::move(process));
        return false;
    });
}

bool FindServerProcesses(std::vector<Process>& matches) {
    return FindProcesses({{"sui", 0}, {"sui_shell", 2000}}, matches);
}

bool SameProcess(const Process& process) {
    Process now = InspectProcess(process.pid, {{process.name, process.uid}});
    return now.pid == process.pid && now.uid == process.uid && now.name == process.name &&
           now.start_time == process.start_time;
}

void SignalProcess(const Process& process, int signal) {
    if (SameProcess(process))
        kill(process.pid, signal);
}

bool StopNamedPair() {
    std::vector<Process> processes;
    if (!FindServerProcesses(processes))
        return false;
    if (processes.empty())
        return true;
    for (const auto& process : processes)
        SignalProcess(process, SIGTERM);
    auto alive = [&]() { return std::any_of(processes.begin(), processes.end(), SameProcess); };
    auto deadline = Clock::now() + std::chrono::seconds(1);
    while (alive() && Clock::now() < deadline)
        usleep(100000);
    for (const auto& process : processes)
        SignalProcess(process, SIGKILL);
    deadline = Clock::now() + kStopTimeout;
    while (alive() && Clock::now() < deadline)
        usleep(100000);
    return !alive();
}

// Process identity/liveness only. The Java servers own Binder registration and retry.
bool PairAlive(pid_t group = -1) {
    std::vector<Process> processes;
    if (!FindServerProcesses(processes) || processes.size() != 2 ||
        processes[0].uid == processes[1].uid)
        return false;
    if (group < 0)
        return true;
    const auto& root = processes[0].uid == 0 ? processes[0] : processes[1];
    const auto& shell = processes[0].uid == 2000 ? processes[0] : processes[1];
    return root.pid == group && getpgid(shell.pid) == group;
}

// Keep the group leader unreaped until its entire startup group has exited.
// The PID cannot be recycled while the leader is still our child.
bool GroupHasLiveProcesses(pid_t group) {
    bool live = false;
    bool scanned = foreach_proc([&](pid_t pid) {
        if (getpgid(pid) != group)
            return false;
        auto stat = read_small_file("/proc/" + std::to_string(pid) + "/stat");
        auto paren = stat.rfind(')');
        if (paren == std::string::npos || paren + 2 >= stat.size())
            live = getpgid(pid) == group;
        else {
            char state = stat[paren + 2];
            live = state != 'Z' && state != 'X' && state != 'x';
        }
        return live;
    });
    return !scanned || live;
}

constexpr const char* kRuntimeKeys[] = {
    "ANDROID_ART_ROOT", "ANDROID_I18N_ROOT",    "ANDROID_TZDATA_ROOT",
    "BOOTCLASSPATH",    "DEX2OATBOOTCLASSPATH", "SYSTEMSERVERCLASSPATH",
};

bool MissingEnv(const char* key) {
    const char* value = getenv(key);
    return !value || !*value;
}

[[maybe_unused]] std::string MissingRuntimeEnv() {
    std::string missing;
    for (auto key : kRuntimeKeys) {
        if (MissingEnv(key)) {
            if (!missing.empty())
                missing += ',';
            missing += key;
        }
    }
    return missing.empty() ? "none" : missing;
}

bool ValidRuntimePath(std::string_view path) {
    if (path.find('$') != path.npos || path.find("//") != path.npos ||
        path.find("/./") != path.npos || path.find("/../") != path.npos)
        return false;
    auto leaf = path.substr(path.rfind('/') + 1);
    if (leaf.empty() || leaf == "." || leaf == "..")
        return false;
    for (auto prefix : {"/apex/", "/system/", "/system_ext/", "/product/", "/vendor/", "/odm/"})
        if (path.find(prefix) == 0)
            return true;
    return false;
}

bool ValidRuntimeValue(std::string_view value, bool root) {
    if (value.size() >= 128 * 1024)
        return false;
    while (true) {
        auto end = value.find(':');
        if (!ValidRuntimePath(value.substr(0, end)))
            return false;
        if (end == value.npos)
            return true;
        if (root)
            return false;
        value.remove_prefix(end + 1);
    }
}

// Late-load can inherit a minimal environment. Read only literal Android exports
// after the framework is ready, when the generated classpath is available.
void RestoreRuntimeEnv() {
    if (std::none_of(std::begin(kRuntimeKeys), std::end(kRuntimeKeys), MissingEnv))
        return;
    std::string values[std::size(kRuntimeKeys)];
    for (bool init : {true, false}) {
        const char* file = init ? "/init.environ.rc" : "/data/system/environ/classpath";
        constexpr size_t limit = 256 * 1024;
        auto data = read_small_file(file, limit);
        if (data.empty() || data.size() == limit || data.find('\0') != data.npos)
            continue;
        char* lines;
        for (char* line = strtok_r(data.data(), "\n", &lines); line;
             line = strtok_r(nullptr, "\n", &lines)) {
            constexpr auto ws = " \t\r";
            char* fields;
            const char* cmd = strtok_r(line, ws, &fields);
            if (!cmd || strcmp(cmd, "export") != 0)
                continue;
            const char* name = strtok_r(nullptr, ws, &fields);
            const char* value = strtok_r(nullptr, ws, &fields);
            if (!name || !value || strtok_r(nullptr, ws, &fields))
                continue;
            std::string_view key(name);
            for (size_t i = 0; i < std::size(kRuntimeKeys); ++i) {
                if (key != kRuntimeKeys[i] || !MissingEnv(kRuntimeKeys[i]))
                    continue;
                bool root = key.find("_ROOT") != key.npos;
                if ((init || !root) && ValidRuntimeValue(value, root))
                    values[i] = value;
            }
        }
    }
    for (size_t i = 0; i < std::size(kRuntimeKeys); ++i) {
        if (!values[i].empty() && setenv(kRuntimeKeys[i], values[i].c_str(), 1) != 0)
            PLOGE("setenv %s", kRuntimeKeys[i]);
    }
}

struct ServerPair {
    pid_t pid = -1;
    Clock::time_point started;
    bool running = false;
    Clock::time_point stop_started{};
    bool stop_timeout_reported = false;
};

enum class LeaderStatus { NoExitObserved, Exited, WaitError };

struct LeaderObservation {
    LeaderStatus state;
    int error = 0;
    int code = 0;
    int status = 0;
};

LeaderObservation PollLeaderStatus(pid_t pid) {
    siginfo_t info{};
    int rc;
    do {
        rc = waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOHANG | WNOWAIT);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0)
        return {LeaderStatus::WaitError, errno};
    if (info.si_pid != 0)
        return {LeaderStatus::Exited, 0, info.si_code, info.si_status};
    return {LeaderStatus::NoExitObserved};
}

void LogPairUnavailable(const ServerPair& pair, const LeaderObservation& leader, unsigned backoff) {
    switch (leader.state) {
        case LeaderStatus::Exited: {
            const char* detail = "unclassified";
            if (leader.code == CLD_EXITED)
                detail = "exit code";
            else if (leader.code == CLD_KILLED || leader.code == CLD_DUMPED)
                detail = "signal";
            LOGW(
                "Sui process pair unavailable, retry in %us (leader pid=%d, si_code=%d, "
                "si_status=%d [%s])",
                backoff, pair.pid, leader.code, leader.status, detail);
            break;
        }
        case LeaderStatus::WaitError:
            LOGW(
                "Sui process pair unavailable, retry in %us (waitid failed for leader pid=%d, "
                "errno=%d)",
                backoff, pair.pid, leader.error);
            break;
        case LeaderStatus::NoExitObserved:
            LOGW("Sui process pair unavailable, retry in %us (%s), leader pid=%d", backoff,
                 pair.running ? "pair liveness not confirmed" : "startup timeout", pair.pid);
            break;
    }
}

// Advance shutdown one tick at a time; retain the leader and block new launches
// until the entire group has drained, even if SIGKILL cannot complete promptly.
void StopOwnedPair(ServerPair& pair) {
    if (pair.pid <= 0)
        return;
    const auto now = Clock::now();
    const bool first = pair.stop_started == Clock::time_point{};
    if (first)
        pair.stop_started = now;
    if (!pair.stop_timeout_reported && now - pair.stop_started >= kStopTimeout) {
        LOGE("Sui process group %d is still stopping; refusing to start another pair", pair.pid);
        pair.stop_timeout_reported = true;
    }

    siginfo_t info{};
    int rc;
    do {
        rc = waitid(P_PID, static_cast<id_t>(pair.pid), &info, WEXITED | WNOHANG | WNOWAIT);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        // Without child ownership, never signal a potentially recycled PID or PGID.
        if (first)
            PLOGE("cannot inspect owned Sui launcher %d", pair.pid);
        return;
    }

    if (info.si_pid != 0 && !GroupHasLiveProcesses(pair.pid)) {
        if (waitpid(pair.pid, nullptr, WNOHANG) == pair.pid) {
            pair = {};
        }
        return;
    }

    if (pair.running && now - pair.stop_started < std::chrono::seconds(1)) {
        if (first)
            kill(-pair.pid, SIGTERM);
        return;
    }
    // Covers the shell child even before its credential transition and PDEATHSIG.
    kill(-pair.pid, SIGKILL);
    kill(pair.pid, SIGKILL);
}

// Only terminate the exact UID/name/start-time identity recorded by PM.
bool RestartPackageOnce(const Metadata& meta) {
    if (!meta.valid || meta.uid == 0 || meta.process == "init" || meta.process == "system_server" ||
        meta.process.rfind("zygote", 0) == 0)
        return true;
    std::vector<Process> processes;
    if (!FindProcesses({{meta.process, meta.uid}}, processes))
        return false;
    for (const auto& process : processes)
        SignalProcess(process, SIGKILL);
    return !processes.empty();
}

struct PendingRestart {
    Metadata target;
    std::chrono::steady_clock::time_point deadline;
};

void PollPendingRestarts(std::vector<PendingRestart>& pending) {
    auto now = std::chrono::steady_clock::now();
    for (auto it = pending.begin(); it != pending.end();) {
        // Retry new PM identities without blocking the root/shell watchdog.
        if (RestartPackageOnce(it->target) || now >= it->deadline)
            it = pending.erase(it);
        else
            ++it;
    }
}

void KillAndReapChild(pid_t pid) {
    if (pid <= 0)
        return;
    kill(pid, SIGKILL);
    while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {
    }
}

// Set while RunSupervisor runs so helper waits keep handling module pause and
// supervising the root/shell pair instead of freezing the main loop.
std::function<void()> g_supervisor_wait_tick;

int WaitChild(pid_t pid, unsigned timeout_seconds) {
    int status = 0;
    const auto deadline = Clock::now() + std::chrono::seconds(timeout_seconds);
    while (!stopping && Clock::now() < deadline) {
        pid_t ret = waitpid(pid, &status, WNOHANG);
        if (ret == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        if (ret < 0 && errno != EINTR)
            return 1;
        if (g_supervisor_wait_tick) {
            g_supervisor_wait_tick();
            // The tick is non-blocking, but count its time against the wait anyway.
            if (Clock::now() >= deadline)
                break;
        }
        usleep(100000);
    }
    KillAndReapChild(pid);
    return 1;
}

pid_t Spawn(const std::vector<std::string>& args, bool new_group = false) {
    if (args.empty())
        return -1;
    const pid_t parent = getpid();
    pid_t pid = fork();
    if (pid != 0) {
        if (pid > 0 && new_group && setpgid(pid, pid) != 0 && errno != EACCES && errno != ESRCH) {
            KillAndReapChild(pid);
            return -1;
        }
        return pid;
    }
    if (new_group) {
        if (setpgid(0, 0) != 0 || prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent)
            _exit(127);
    }
    // The inherited working directory may have been replaced during a module update.
    if (chdir("/") != 0)
        _exit(127);
    // Do not inherit the supervisor's cooperative stop handler before exec.
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    std::vector<char*> argv;
    for (const auto& arg : args)
        argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    int null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd >= 0) {
        // A closed standard descriptor may be reused by open(); dup2(fd, fd) preserves CLOEXEC.
        if (null_fd <= STDERR_FILENO && fcntl(null_fd, F_SETFD, 0) < 0)
            _exit(127);
        dup2(null_fd, STDIN_FILENO);
        dup2(null_fd, STDOUT_FILENO);
        dup2(null_fd, STDERR_FILENO);
        if (null_fd > 2)
            close(null_fd);
    }
    execv(args[0].c_str(), argv.data());
    PLOGE("execv %s", args[0].c_str());
    _exit(127);
}

void RestartChangedTarget(const Metadata& previous, const Metadata& current,
                          std::vector<PendingRestart>& pending) {
    if (SameMetadata(previous, current))
        return;
    if (previous.valid && (previous.uid != current.uid || previous.process != current.process))
        RestartPackageOnce(previous);
    pending.push_back({current, Clock::now() + std::chrono::seconds(10)});
}

bool ApplyMetadataResult(Metadata& ui, Metadata& settings, int rc,
                         std::vector<PendingRestart>& pending, ServerPair& pair) {
    Metadata new_ui, new_settings;
    if (rc != 0 || !ReadPackagesMetadata(SUI_PACKAGES_FILE, new_ui, new_settings)) {
        LOGW("Installer failed (%d); %s", rc,
             ui.valid && settings.valid ? "keeping validated metadata" : "metadata unavailable");
        return false;
    }
    if (!SameMetadata(ui, new_ui) || !SameMetadata(settings, new_settings)) {
        LOGI("package metadata changed, refreshing injected processes");
        pending.clear();
        RestartChangedTarget(ui, new_ui, pending);
        RestartChangedTarget(settings, new_settings, pending);
        PollPendingRestarts(pending);
        StopOwnedPair(pair);
    }
    ui = new_ui;
    settings = new_settings;
    return true;
}

// PackageManager can take up to 120 seconds to become ready. Its Java query
// must never block the native watchdog from recovering a crashed server pair.
struct MetadataRefresh {
    pid_t pid = -1;
    std::chrono::steady_clock::time_point started;
    bool cancelled = false;
};

// Installer writes through a per-process temporary file before renaming.
// A cancelled refresh must not leave that partial file behind.
void RemoveMetadataTempFiles(pid_t pid) {
    const std::string suffix = ".new." + std::to_string(pid);
    unlink((std::string(SUI_PACKAGES_FILE) + suffix).c_str());
}

void CancelMetadataRefresh(MetadataRefresh& refresh, bool during_wait = false) {
    if (refresh.pid <= 0)
        return;
    const pid_t pid = refresh.pid;
    if (during_wait) {
        // A wait tick must not block in waitpid(); the main loop reaps it. Remember
        // the cancellation so the eventual reap still drops the temp file even if
        // the module is re-enabled before the main loop handles the pause.
        if (!refresh.cancelled) {
            refresh.cancelled = true;
            LOGI("stopping Java metadata installer (pid=%d)", pid);
            kill(pid, SIGKILL);
        }
        return;
    }
    LOGI("stopping Java metadata installer (pid=%d)", pid);
    KillAndReapChild(pid);
    RemoveMetadataTempFiles(pid);
    refresh = {};
}

void StartMetadataRefresh(const std::string& module, MetadataRefresh& refresh) {
    refresh = {};
    const std::string dex = "-Djava.class.path=" + module + "/sui.dex";
    refresh.pid = Spawn({"/system/bin/app_process", dex, "/system/bin", "--nice-name=sui_installer",
                         "rikka.sui.installer.Installer", SUI_DATA_DIR});
    refresh.started = std::chrono::steady_clock::now();
    if (refresh.pid < 0) {
        PLOGE("start Java metadata installer");
        return;
    }
    LOGI("Java installer launch pid=%d", refresh.pid);
}

// Return true only once the outstanding installer attempt has finished.
bool PollMetadataRefresh(MetadataRefresh& refresh, Metadata& ui, Metadata& settings,
                         std::vector<PendingRestart>& pending, ServerPair& pair,
                         bool& packages_ready, bool during_wait) {
    if (refresh.pid <= 0)
        return false;
    int status = 0;
    pid_t result = waitpid(refresh.pid, &status, WNOHANG);
    if (result < 0 && errno == EINTR)
        return false;
    if (result == 0) {
        if (std::chrono::steady_clock::now() - refresh.started < std::chrono::seconds(125) ||
            during_wait)
            return false;
        LOGW("Java installer timed out (pid=%d)", refresh.pid);
        KillAndReapChild(refresh.pid);
        RemoveMetadataTempFiles(refresh.pid);
        refresh = {};
        return true;
    } else if (result < 0) {
        PLOGE("waitpid installer pid=%d", refresh.pid);
    } else if (WIFSIGNALED(status)) {
        LOGW("Java installer pid=%d signal=%d", refresh.pid, WTERMSIG(status));
    } else if (WIFEXITED(status)) {
        LOGI("Java installer pid=%d exit=%d", refresh.pid, WEXITSTATUS(status));
    }
    const pid_t pid = refresh.pid;
    if (refresh.cancelled) {
        RemoveMetadataTempFiles(pid);
        refresh = {};
        return false;
    }
    int rc = result == pid && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
    if (rc != 0)
        RemoveMetadataTempFiles(pid);
    refresh.pid = -1;
    if (ApplyMetadataResult(ui, settings, rc, pending, pair))
        packages_ready = true;
    return true;
}

void EnsureLogCollector(const std::string& module, pid_t& collector) {
    if (collector > 0) {
        pid_t result = waitpid(collector, nullptr, WNOHANG);
        if (result == 0 || (result < 0 && errno == EINTR))
            return;
        collector = -1;
    }
    if (stopping)
        return;
    const std::string binary = module + "/bin/sui_logcat";
    pid_t checker = Spawn({binary, "status", SUI_DATA_DIR});
    if (checker > 0 && WaitChild(checker, 3) == 0)
        return;
    if (stopping)
        return;
    collector = Spawn({binary, "run", SUI_DATA_DIR});
    if (collector < 0)
        LOGW("failed to launch log collector");
}

// Keep the existing adb_root native backend. Policy is normally loaded by
// Magisk/KernelSU/APatch; only apply it explicitly when the native checker
// says the effective policy is missing.
bool CheckAdbPolicy(const std::string& module) {
    const std::string checker = module + "/bin/sepolicy_checker";
    chmod(checker.c_str(), 0755);
    auto check = [&]() -> bool {
        pid_t pid = Spawn({checker});
        return pid > 0 && WaitChild(pid, 10) == 0;
    };
    if (check())
        return true;
    if (stopping)
        return false;
    const std::string rules = module + "/sepolicy.rule";
    std::vector<std::vector<std::string>> candidates = {
        {"/data/adb/ksud", "sepolicy", "apply", rules},
        {"/data/adb/ksu/bin/ksud", "sepolicy", "apply", rules},
        {"/data/adb/ap/bin/apd", "sepolicy", "apply", rules},
        {"/data/adb/apd", "sepolicy", "apply", rules},
        {"/sbin/magiskpolicy", "--live", "--apply", rules},
        {"/debug_ramdisk/magiskpolicy", "--live", "--apply", rules},
        {"/data/adb/magisk/magiskpolicy", "--live", "--apply", rules},
    };
    for (const auto& command : candidates) {
        if (stopping)
            return false;
        if (access(command[0].c_str(), X_OK) != 0)
            continue;
        pid_t pid = Spawn(command);
        if (pid > 0 && WaitChild(pid, 15) == 0 && check())
            return true;
    }
    LOGW("adb root SELinux policy verification failed");
    return false;
}

constexpr char kAdbdLabel[] = "u:r:adbd:s0";

enum class BootMarkerState { Inactive, Current, Error };
enum class AdbRootResult { Done, Applied, Failed, Deferred, Retry, Pending, WaitingForAdb };

bool ModulePaused(const std::string& module);

std::optional<SuiSettingsFile> ReadAdbRootConfig() {
    ScopedFd fd(open(SUI_SETTINGS_CONF, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (fd.get() < 0)
        return std::nullopt;
    char buffer[256];
    const ssize_t count = read_eintr(fd.get(), buffer, sizeof(buffer));
    if (count <= 0 || count >= static_cast<ssize_t>(sizeof(buffer)))
        return std::nullopt;
    SuiSettingsFile settings;
    if (!ParseSuiSettings(std::string(buffer, static_cast<size_t>(count)), settings))
        return std::nullopt;
    return settings;
}

bool MatchesAdbRootRequest(const std::string& request, bool enabled) {
    auto config = ReadAdbRootConfig();
    return config && config->adb_root_enabled == enabled && config->adb_root_request == request;
}

void PublishAdbRootApplyStatus(const std::string& request, bool enabled, const char* state) {
    if (request.empty() || !MatchesAdbRootRequest(request, enabled))
        return;
    char boot[40];
    if (!sui::adbd::ReadBootUuid(boot, sizeof(boot)))
        return;
    // The management IPC record stores the raw kernel boot UUID.
    const auto status = "v1\n" + request + "\n" + boot + "\n" + state + "\n";
    char tmp[] = SUI_ADB_ROOT_APPLY_STATUS ".XXXXXX";
    ScopedFd fd(mkstemp(tmp));
    if (fd.get() < 0) {
        PLOGE("create ADB root apply status");
        return;
    }
    if (write_full(fd.get(), status.data(), status.size()) != 0) {
        PLOGE("write ADB root apply status");
    } else if (MatchesAdbRootRequest(request, enabled)) {
        // The consumer also verifies the current request, covering a change
        // between this check and the rename.
        if (rename(tmp, SUI_ADB_ROOT_APPLY_STATUS) == 0)
            return;
        PLOGE("publish ADB root apply status");
    }
    unlink(tmp);
}

bool AdbRootOff() {
    const auto config = ReadAdbRootConfig();
    return config && !config->adb_root_enabled;
}

BootMarkerState ReadAdbBootMarker(const char* path, const char* expected) {
    ScopedFd fd(open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (fd.get() < 0)
        return errno == ENOENT ? BootMarkerState::Inactive : BootMarkerState::Error;
    char found[64];
    const ssize_t count = read_eintr(fd.get(), found, sizeof(found));
    if (count < 0)
        return BootMarkerState::Error;
    const size_t size = strlen(expected);
    return static_cast<size_t>(count) == size && memcmp(found, expected, size) == 0
               ? BootMarkerState::Current
               : BootMarkerState::Inactive;
}

int RequestAdbdProperty(const char* name, const char* value) {
    const pid_t pid = Spawn({"/system/bin/setprop", name, value});
    return pid > 0 ? WaitChild(pid, 5) : -1;
}

pid_t AdbdServicePid() {
    char value[PROP_VALUE_MAX]{};
    if (__system_property_get("init.svc_debug_pid.adbd", value) <= 0)
        return -1;
    char* end = nullptr;
    errno = 0;
    const long pid = strtol(value, &end, 10);
    return !errno && end != value && !*end && pid > 0 && pid <= INT_MAX ? static_cast<pid_t>(pid)
                                                                        : -1;
}

// Before the first start, init.svc.adbd can be unset. ctl.restart would start it.
bool AdbdNotStartedOrStopped(pid_t previous_pid) {
    if (previous_pid > 0)
        return false;
    char state[PROP_VALUE_MAX]{};
    __system_property_get("init.svc.adbd", state);
    return (!state[0] || strcmp(state, "stopped") == 0) && AdbdServicePid() <= 0;
}

bool SystemAdbEnabled() {
    char wireless[PROP_VALUE_MAX]{};
    __system_property_get("persist.adb.tls_server.enable", wireless);
    if (strcmp(wireless, "1") == 0)
        return true;
    // UsbDeviceManager publishes this for both legacy and Gadget HAL paths.
    // sys.usb.config/state may be unused or stale when a Gadget HAL is active.
    char usb[PROP_VALUE_MAX]{};
    __system_property_get("persist.sys.usb.config", usb);
    std::string_view functions(usb);
    while (!functions.empty()) {
        const auto end = functions.find(',');
        if (functions.substr(0, end) == "adb")
            return true;
        if (end == std::string_view::npos)
            break;
        functions.remove_prefix(end + 1);
    }
    return false;
}

bool AdbdRunning() {
    char state[PROP_VALUE_MAX]{};
    __system_property_get("init.svc.adbd", state);
    return strcmp(state, "running") == 0;
}

AdbRootResult RestartRunningAdbd(pid_t pid, const std::string& start) {
    if (pid <= 0 || start.empty())
        return AdbRootResult::WaitingForAdb;
    // Property writes can block waiting for init. Keep the existing bounded
    // child wait so the supervisor continues to service its root/shell pair.
    const pid_t parent = getpid();
    const pid_t child = fork();
    if (child == 0) {
        // This child does not exec, so it must not outlive the inherited locks.
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent)
            _exit(1);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        // Recheck in the child immediately before submitting to init. Killing
        // adbd instead would count as an APEX service crash.
        if (!SystemAdbEnabled() || !AdbdRunning() || AdbdServicePid() != pid ||
            read_proc_start_time(pid) != start)
            _exit(2);
        _exit(__system_property_set("ctl.restart", "adbd") == 0 ? 0 : 1);
    }
    const int result = child > 0 ? WaitChild(child, 5) : -1;
    if (result == 2)
        return AdbRootResult::WaitingForAdb;
    if (result == 0)
        return AdbRootResult::Pending;
    LOGW("could not request restart of running adbd");
    return AdbRootResult::Failed;
}

uint64_t AdbdControlGeneration() {
    timespec now{};
    if (clock_gettime(CLOCK_BOOTTIME, &now) != 0)
        return 0;
    return static_cast<uint64_t>(now.tv_sec) * 1000000000ULL + now.tv_nsec;
}

bool ParseStartTime(const std::string& value, uint64_t& result) {
    if (value.empty())
        return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long long parsed = strtoull(value.c_str(), &end, 10);
    if (errno || !end || *end)
        return false;
    result = parsed;
    return true;
}

bool ReadOwnSecurityContext(char* context, size_t size) {
    ScopedFd fd(open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0)
        return false;
    const ssize_t count = read_eintr(fd.get(), context, size);
    if (count < 0)
        return false;
    auto length = static_cast<size_t>(count);
    if (length == 0 || length >= size) {
        errno = length == 0 ? EINVAL : ERANGE;
        return false;
    }
    if (context[length - 1] == '\0')
        --length;
    if (length > 0 && context[length - 1] == '\n')
        --length;
    if (length == 0 || memchr(context, '\0', length) != nullptr ||
        memchr(context, '\n', length) != nullptr) {
        errno = EINVAL;
        return false;
    }
    context[length] = '\0';
    return true;
}

int CreateAdbdControlSocket() {
    const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    constexpr size_t name_length = sizeof(sui::adbd::control::kSocketName) - 1;
    static_assert(name_length + 1 <= sizeof(address.sun_path));
    memcpy(address.sun_path + 1, sui::adbd::control::kSocketName, name_length);
    const auto address_length =
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + name_length);
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), address_length) != 0 ||
        listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

struct AdbdControlResult {
    bool complete = false;
    pid_t pid = -1;
    std::string start_time;
    std::string request;
    sui::adbd::control::Decision decision = sui::adbd::control::Decision::Deny;
    sui::adbd::control::ReadyResult ready = sui::adbd::control::ReadyResult::HookFailed;
};

struct AdbdControlSession {
    explicit AdbdControlSession(int fd) : connection(fd) {
    }

    ScopedFd connection;
    Clock::time_point deadline = Clock::now() + std::chrono::seconds(2);
    AdbdControlResult result;
    std::optional<sui::adbd::control::Policy> policy;
};

AdbdControlResult ServeAdbdControl(int listener, const std::string& module, int timeout_ms,
                                   std::optional<AdbdControlSession>& session) {
    const auto fail = [&session](const char* stage, int error = 0) {
        LOGW("adbd ZN control: %s failed (errno=%d)", stage, error);
        session.reset();
        return AdbdControlResult{};
    };
    if (listener < 0)
        return {};
    if (session && Clock::now() >= session->deadline)
        return fail(session->policy ? "receive READY timeout" : "receive HELLO timeout");
    pollfd event{session ? session->connection.get() : listener, POLLIN, 0};
    int poll_result;
    do {
        poll_result = poll(&event, 1, timeout_ms);
    } while (poll_result < 0 && errno == EINTR);
    if (poll_result <= 0)
        return {};
    if (!(event.revents & POLLIN))
        return session ? fail("peer disconnected") : AdbdControlResult{};

    if (!session) {
        const int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0)
            return fail("accept", errno);
        session.emplace(fd);
        ucred credentials{};
        socklen_t length = sizeof(credentials);
        char peer_context[128]{};
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0)
            return fail("SO_PEERCRED", errno);
        if (length != sizeof(credentials) || credentials.uid != 0 || credentials.pid <= 0)
            return fail("peer credentials");
        errno = 0;
        if (!sui::adbd::control::ReadPeerContext(fd, peer_context, sizeof(peer_context)))
            return fail("SO_PEERSEC", errno);
        if (strcmp(peer_context, kAdbdLabel) != 0)
            return fail("validate peer label");
        session->result.pid = credentials.pid;
        session->result.start_time = read_proc_start_time(credentials.pid);
    }

    const int fd = session->connection.get();
    auto& result = session->result;
    if (!session->policy) {
        sui::adbd::control::Hello hello;
        errno = 0;
        if (!sui::adbd::control::ReceivePacket(fd, hello))
            return errno == EAGAIN || errno == EWOULDBLOCK ? AdbdControlResult{}
                                                           : fail("receive HELLO", errno);
        if (!sui::adbd::control::ValidHeader(hello.header,
                                             sui::adbd::control::MessageType::Hello) ||
            !hello.nonce)
            return fail("validate HELLO header");
        uint64_t actual_start = 0;
        if (!ParseStartTime(result.start_time, actual_start) || hello.start_time != actual_start)
            return fail("validate peer start time");

        sui::adbd::control::Policy policy;
        policy.nonce = hello.nonce;
        policy.generation = AdbdControlGeneration();
        auto config = ReadAdbRootConfig();
        const bool allow =
            config && config->adb_root_enabled && !ModulePaused(module) && config->adb_root_zn;
        result.request = config ? config->adb_root_request : "";
        policy.decision =
            allow ? sui::adbd::control::Decision::Allow : sui::adbd::control::Decision::Deny;
        snprintf(policy.request, sizeof(policy.request), "%s", result.request.c_str());
        // The effective policy label is the supervisor's own security context: the process
        // never changes it after binding the control socket, so /proc/self/attr/current matches
        // the label adbd reads back with SO_PEERSEC. Reading procfs directly also works before
        // (or without) libselinux being initialized in this process, which a pure ZN toggle
        // never does; Sui's getcon() wrapper returns ENOSYS in that state.
        if (!ReadOwnSecurityContext(policy.root_label, sizeof(policy.root_label)))
            return fail("read supervisor label", errno);
        if (!policy.generation)
            return fail("read boot generation");
        errno = 0;
        if (!sui::adbd::control::SendPacket(fd, policy))
            return fail("send POLICY", errno);
        session->policy = policy;
        session->deadline = Clock::now() + std::chrono::seconds(2);
    }

    const auto& policy = *session->policy;
    sui::adbd::control::Ready ready;
    errno = 0;
    if (!sui::adbd::control::ReceivePacket(fd, ready))
        return errno == EAGAIN || errno == EWOULDBLOCK ? AdbdControlResult{}
                                                       : fail("receive READY", errno);
    if (!sui::adbd::control::ValidHeader(ready.header, sui::adbd::control::MessageType::Ready) ||
        ready.nonce != policy.nonce || ready.generation != policy.generation)
        return fail("validate READY");

    result.complete = true;
    result.decision = policy.decision;
    result.ready = ready.result;
    if (ready.result == sui::adbd::control::ReadyResult::HookFailed)
        LOGW("adbd ZN hook setup failed: reason=%u", ready.failure);
    auto complete = std::move(result);
    session.reset();
    return complete;
}

bool RecordApexRevocation(const char* boot) {
    char tmp[] = SUI_APEX_REVOKE_PENDING ".XXXXXX";
    ScopedFd fd(mkstemp(tmp));
    if (fd.get() < 0)
        return false;
    if (write_full(fd.get(), boot, strlen(boot)) == 0 && rename(tmp, SUI_APEX_REVOKE_PENDING) == 0)
        return true;
    unlink(tmp);
    return false;
}

AdbRootResult CompleteApexRevocation(const char* state) {
    if (unlink(SUI_APEX_REVOKE_PENDING) != 0 && errno != ENOENT)
        return AdbRootResult::Retry;
    LOGI("ADB root bind mount revoked; %s", state);
    return AdbRootResult::Applied;
}

AdbRootResult RevokePreparedApexAdbRoot(int listener, const std::string& module,
                                        std::optional<AdbdControlSession>& session) {
    if (stopping || !AdbRootOff())
        return AdbRootResult::Deferred;
    ScopedFd lock(open(SUI_ADBD_SETUP_LOCK, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (lock.get() < 0 || flock(lock.get(), LOCK_EX | LOCK_NB) != 0)
        return AdbRootResult::Retry;
    const auto mounts = inspect_adbd_apex_mounts();
    if (mounts == AdbdApexMounts::Unknown) {
        LOGW("ADB root: refusing to detach unrecognized adbd APEX mounts");
        return AdbRootResult::Retry;
    }

    char boot[64]{};
    if (!sui::adbd::CurrentBootMarker(boot, sizeof(boot)))
        return AdbRootResult::Retry;
    const auto pending = ReadAdbBootMarker(SUI_APEX_REVOKE_PENDING, boot);
    if (pending == BootMarkerState::Error)
        return AdbRootResult::Retry;
    if (mounts == AdbdApexMounts::Absent && pending == BootMarkerState::Inactive)
        return AdbRootResult::Done;
    if (stopping || !AdbRootOff())
        return AdbRootResult::Deferred;

    // Keep the obligation to restart across an interrupted or partial detach.
    if (pending != BootMarkerState::Current && !RecordApexRevocation(boot)) {
        PLOGE("record adbd APEX revocation");
        return AdbRootResult::Retry;
    }
    if (RequestAdbdProperty("service.adb.root", "0") != 0) {
        LOGW("ADB root: could not reset the root request");
        return AdbRootResult::Retry;
    }
    if (!detach_adbd_apex_mounts()) {
        LOGW("ADB root: could not restore the stock adbd APEX");
        return AdbRootResult::Retry;
    }
    const pid_t pid = AdbdServicePid();
    if (adbd_apex_running_stock(pid))
        return CompleteApexRevocation("stock adbd is running");
    if (AdbdNotStartedOrStopped(pid))
        return CompleteApexRevocation("adbd is not running");
    const auto restart = RestartRunningAdbd(pid, read_proc_start_time(pid));
    if (restart != AdbRootResult::Pending)
        return restart == AdbRootResult::Failed ? AdbRootResult::Retry : restart;

    const auto deadline = Clock::now() + std::chrono::seconds(3);
    while (!stopping && Clock::now() < deadline) {
        if (adbd_apex_running_stock(AdbdServicePid()))
            return CompleteApexRevocation("stock adbd is running");
        if (AdbdNotStartedOrStopped(AdbdServicePid()))
            return CompleteApexRevocation("adbd stopped during revocation");
        ServeAdbdControl(listener, module, 100, session);
    }
    if (stopping)
        return AdbRootResult::Deferred;
    LOGW("ADB root: stock adbd not confirmed after APEX detach");
    return AdbRootResult::Retry;
}

bool MayPrepareAdbRoot(const std::string& module, const std::string& request) {
    return !stopping && !ModulePaused(module) && MatchesAdbRootRequest(request, true);
}

bool MayApplyZnAdbRoot(const std::string& module, const std::string& request, bool enabled) {
    return enabled ? MayPrepareAdbRoot(module, request)
                   : !stopping && MatchesAdbRootRequest(request, false);
}

enum class AdbdConfirmation { Zn, BindMount };

struct PendingAdbRoot {
    AdbdConfirmation kind;
    pid_t previous_pid;
    std::string previous_start;
    Clock::time_point deadline;
};

bool LegacyAdbdOverlayPresent() {
    return access("/system/bin/adbd_real", F_OK) == 0 || errno != ENOENT;
}

bool StockAdbdReadyForZn(pid_t pid) {
    if (LegacyAdbdOverlayPresent())
        return false;
    if (access("/apex/com.android.adbd", F_OK) != 0)
        return errno == ENOENT;
    return adbd_apex_mounts_stock() && (pid <= 0 || adbd_apex_running_stock(pid));
}

// An Off request must not depend on the ZN client coming back: ZN can stop
// injecting adbd after repeated restarts, and a fresh adbd then never sends
// READY. A new stock adbd started after the restart cannot install Sui hooks
// while the request is Off (every handshake is denied), so the process and
// mount state alone confirm the revocation.
bool StockAdbdStartedAfter(const PendingAdbRoot& pending) {
    const pid_t pid = AdbdServicePid();
    if (pid <= 0)
        return false;
    const auto start = read_proc_start_time(pid);
    if (start.empty())
        return false;
    if (pid == pending.previous_pid &&
        (pending.previous_start.empty() || start == pending.previous_start))
        return false;
    return StockAdbdReadyForZn(pid) && AdbdServicePid() == pid &&
           read_proc_start_time(pid) == start;
}

AdbRootResult StartZnAdbRoot(int listener, const std::string& module, const std::string& request,
                             bool enabled, std::optional<PendingAdbRoot>& pending) {
    if (enabled && listener < 0) {
        LOGW("ADB root setting saved, but the ZN control socket is unavailable");
        return AdbRootResult::Failed;
    }
    const pid_t previous_pid = AdbdServicePid();
    const auto previous_start = previous_pid > 0 ? read_proc_start_time(previous_pid) : "";
    if (!MayApplyZnAdbRoot(module, request, enabled))
        return AdbRootResult::Deferred;
    if (!enabled) {
        const int reset_rc = RequestAdbdProperty("service.adb.root", "0");
        if (reset_rc != 0) {
            LOGW("ADB root revocation could not reset the root request: %d", reset_rc);
            return AdbRootResult::Failed;
        }
    }
    if (!MayApplyZnAdbRoot(module, request, enabled))
        return AdbRootResult::Deferred;
    if (enabled && !StockAdbdReadyForZn(0)) {
        LOGW("ADB root ZN setup blocked: stock adbd mounts not confirmed");
        return AdbRootResult::Failed;
    }
    if (!enabled && AdbdNotStartedOrStopped(previous_pid)) {
        LOGI("ADB root ZN hooks already absent because adbd is not running");
        return AdbRootResult::Applied;
    }

    // Exactly one restart for this request. A failed/ambiguous request or a
    // missing acknowledgment must not cause another restart while still On.
    const auto restart = RestartRunningAdbd(previous_pid, previous_start);
    if (restart != AdbRootResult::Pending)
        return restart;
    // Revocation must request the restart even when its confirmation channel is unavailable.
    if (listener < 0) {
        LOGW("ADB root revocation restart requested, but the ZN control socket is unavailable");
        return AdbRootResult::Failed;
    }

    pending = PendingAdbRoot{AdbdConfirmation::Zn, previous_pid, previous_start,
                             Clock::now() + std::chrono::seconds(10)};
    return AdbRootResult::Pending;
}

bool ZnAdbRootConfirmed(const AdbdControlResult& control, const std::string& request,
                        bool enabled) {
    const auto expected_decision =
        enabled ? sui::adbd::control::Decision::Allow : sui::adbd::control::Decision::Deny;
    const auto expected_ready = enabled ? sui::adbd::control::ReadyResult::HooksInstalled
                                        : sui::adbd::control::ReadyResult::NoHooks;
    return control.complete && control.request == request &&
           control.decision == expected_decision && control.ready == expected_ready &&
           AdbdServicePid() == control.pid &&
           read_proc_start_time(control.pid) == control.start_time;
}

AdbRootResult PollZnAdbRoot(const PendingAdbRoot& pending, const AdbdControlResult& control,
                            const std::string& module, const std::string& request, bool enabled) {
    if (!MayApplyZnAdbRoot(module, request, enabled))
        return AdbRootResult::Deferred;
    const bool fresh =
        control.pid != pending.previous_pid ||
        (!pending.previous_start.empty() && control.start_time != pending.previous_start);
    if (fresh && ZnAdbRootConfirmed(control, request, enabled)) {
        LOGI("ADB root ZN %s confirmed for adbd pid=%d",
             enabled ? "hook installation" : "hook removal", control.pid);
        return AdbRootResult::Applied;
    }
    if (AdbdNotStartedOrStopped(AdbdServicePid()))
        return enabled ? AdbRootResult::WaitingForAdb : AdbRootResult::Applied;
    if (enabled && !SystemAdbEnabled())
        return AdbRootResult::WaitingForAdb;
    if (Clock::now() < pending.deadline)
        return AdbRootResult::Pending;
    if (!enabled && StockAdbdStartedAfter(pending)) {
        LOGI("ADB root hook removal confirmed without ZN acknowledgment for adbd pid=%d",
             AdbdServicePid());
        return AdbRootResult::Applied;
    }
    LOGW("ADB root setting saved, but ZN hook state confirmation timed out");
    return AdbRootResult::Failed;
}

bool IsAdbdRunningFromBackup(pid_t pid, bool apex_only, bool require_preload) {
    if (pid <= 0)
        return false;
    const auto start = read_proc_start_time(pid);
    return !start.empty() && adbd_running_from_backup(pid, apex_only, require_preload) &&
           AdbdServicePid() == pid && read_proc_start_time(pid) == start;
}

AdbRootResult PollBindMountAdbRoot(const PendingAdbRoot& pending, const std::string& module,
                                   const std::string& request) {
    if (!MayPrepareAdbRoot(module, request))
        return AdbRootResult::Deferred;
    if (!SystemAdbEnabled() || AdbdNotStartedOrStopped(AdbdServicePid()))
        return AdbRootResult::WaitingForAdb;
    const pid_t pid = AdbdServicePid();
    if ((pid != pending.previous_pid || (!pending.previous_start.empty() &&
                                         read_proc_start_time(pid) != pending.previous_start)) &&
        IsAdbdRunningFromBackup(pid, false, true)) {
        LOGI("ADB root Bind Mount confirmed for adbd pid=%d", pid);
        return AdbRootResult::Applied;
    }
    if (Clock::now() < pending.deadline)
        return AdbRootResult::Pending;
    LOGW("ADB root Bind Mount not confirmed after adbd restart");
    return AdbRootResult::Failed;
}

// Adbd is often already running when service.sh executes. A successful
// preparation therefore requires an adbd restart to pick up the backend.
AdbRootResult PrepareAdbRoot(int listener, const std::string& module, const std::string& request,
                             std::optional<PendingAdbRoot>& pending) {
    if (!MayPrepareAdbRoot(module, request))
        return AdbRootResult::Deferred;
    if (!SystemAdbEnabled() || !AdbdRunning() || AdbdServicePid() <= 0)
        return AdbRootResult::WaitingForAdb;
    auto config = ReadAdbRootConfig();
    const bool inject = config && config->adb_root_zn;
    if (!CheckAdbPolicy(module))
        LOGW("continuing optional adb root setup with unverified SELinux rules");
    if (!MayPrepareAdbRoot(module, request))
        return AdbRootResult::Deferred;
    // Both backends restart adbd; start from a clean root request like Off -> On.
    if (RequestAdbdProperty("service.adb.root", "0") != 0) {
        LOGW("ADB root: could not reset the root request before restart");
        return AdbRootResult::Retry;
    }
    if (inject) {
        ScopedFd lock(open(SUI_ADBD_SETUP_LOCK, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
        if (lock.get() < 0 || flock(lock.get(), LOCK_EX | LOCK_NB) != 0)
            return AdbRootResult::Retry;
        // Switching from Bind Mount: detach its APEX overlay before the single
        // restart into the ZN backend.
        const auto mounts = inspect_adbd_apex_mounts();
        if (mounts == AdbdApexMounts::Unknown) {
            LOGW("ADB root: refusing to switch from unrecognized adbd APEX mounts");
            return AdbRootResult::Retry;
        }
        if (mounts == AdbdApexMounts::Owned) {
            LOGI("ADB root: switching to ZN, detaching APEX bind mounts");
            if (!detach_adbd_apex_mounts()) {
                LOGW("ADB root: could not detach APEX bind mounts before ZN setup");
                return AdbRootResult::Retry;
            }
        }
        return StartZnAdbRoot(listener, module, request, true, pending);
    }

    std::string command = module + "/bin/adb_root";
    char* args[] = {const_cast<char*>(command.c_str()), const_cast<char*>(module.c_str()), nullptr};
    bool already_prepared = false;
    const int rc = prepare_adb_root_main(2, args, &already_prepared);
    if (rc != 0) {
        LOGW("ADB root bind mount preparation failed: %d", rc);
        return AdbRootResult::Retry;
    }
    LOGI("ADB root bind mount preparation: already_prepared=%d", already_prepared);
    if (!MayPrepareAdbRoot(module, request))
        return AdbRootResult::Deferred;
    // If a previous supervisor died between mounting and requesting restart,
    // adbd may still be executing the original APEX inode.
    const pid_t previous_pid = AdbdServicePid();
    if (already_prepared && IsAdbdRunningFromBackup(previous_pid, true, !request.empty())) {
        LOGI("APEX adb root is already active; skipping adbd restart");
        return AdbRootResult::Applied;
    }
    const auto previous_start = previous_pid > 0 ? read_proc_start_time(previous_pid) : "";
    const auto restart = RestartRunningAdbd(previous_pid, previous_start);
    if (restart != AdbRootResult::Pending)
        return restart == AdbRootResult::Failed ? AdbRootResult::Retry : restart;
    LOGI("ADB root preparation: adbd restart request accepted");
    if (request.empty())
        return AdbRootResult::Done;
    pending = PendingAdbRoot{AdbdConfirmation::BindMount, previous_pid, previous_start,
                             Clock::now() + std::chrono::seconds(10)};
    return AdbRootResult::Pending;
}

void ReconcileAdbRoot(int listener, const std::string& module, bool paused, bool resumed,
                      std::optional<bool>& last_enabled, std::string& last_request,
                      std::optional<Clock::time_point>& next_action, unsigned& attempts,
                      bool& waiting_for_adb, std::optional<PendingAdbRoot>& pending,
                      const AdbdControlResult& control,
                      std::optional<AdbdControlSession>& session) {
    constexpr unsigned kMaxAttempts = 5;
    const auto config = ReadAdbRootConfig();
    if (!config)
        return;

    const bool enabled = config->adb_root_enabled;
    const auto request = config->adb_root_request;
    if (last_enabled != enabled || last_request != request ||
        (resumed && enabled && attempts == kMaxAttempts)) {
        LOGI("ADB root requested state: %s", enabled ? "on" : "off");
        last_enabled = enabled;
        last_request = request;
        next_action = Clock::now();
        attempts = 0;
        waiting_for_adb = false;
        pending.reset();
    }

    AdbRootResult result;
    if (pending) {
        result = pending->kind == AdbdConfirmation::Zn
                     ? PollZnAdbRoot(*pending, control, module, request, enabled)
                     : PollBindMountAdbRoot(*pending, module, request);
        if (result == AdbRootResult::Pending)
            return;
        if (result == AdbRootResult::WaitingForAdb) {
            // Keep the outstanding restart across a system stop/start. Reissuing
            // it could repeatedly restart adbd and exhaust ZN's injection budget.
            pending->deadline = Clock::now() + std::chrono::seconds(10);
        } else {
            pending.reset();
        }
        if (result == AdbRootResult::Deferred && paused && enabled)
            next_action = Clock::now();
    } else {
        // An On request stays queued while paused. Still reconcile an explicit Off.
        if (!next_action || (enabled && paused))
            return;
        if (enabled && config->adb_root_zn && SystemAdbEnabled() &&
            ZnAdbRootConfirmed(control, request, true) && StockAdbdReadyForZn(control.pid)) {
            // A natural system start can finish ZN setup while the request is
            // waiting. Its successful handshake needs no additional restart.
            LOGI("ADB root ZN confirmed after system ADB start for pid=%d", control.pid);
            result = AdbRootResult::Applied;
        } else {
            if (Clock::now() < *next_action || (enabled && config->adb_root_zn && session))
                return;
            result = enabled ? PrepareAdbRoot(listener, module, request, pending)
                             : RevokePreparedApexAdbRoot(listener, module, session);
        }
        if (!enabled && result == AdbRootResult::Done)
            result = StartZnAdbRoot(listener, module, request, false, pending);
        if (result == AdbRootResult::Pending) {
            next_action.reset();
            return;
        }
    }
    // Legacy /system overlay revocation is not supported. Keep the old
    // action for untracked callers without claiming it took effect.
    if (!enabled && !request.empty() && result == AdbRootResult::Applied &&
        LegacyAdbdOverlayPresent()) {
        LOGW("ADB root off not confirmed: legacy adbd overlay present or unreadable");
        result = AdbRootResult::Failed;
    }
    if (result == AdbRootResult::Deferred)
        return;
    if (result == AdbRootResult::WaitingForAdb) {
        if (!waiting_for_adb) {
            PublishAdbRootApplyStatus(request, enabled, "waiting_adb");
            LOGI("ADB root setting saved; waiting for system ADB");
            waiting_for_adb = true;
        }
        // Waiting for Android is not a failed attempt. Revisit the saved
        // request when its USB or wireless debugging service becomes ready.
        next_action = Clock::now() + std::chrono::seconds(1);
        return;
    }
    if (result != AdbRootResult::Retry) {
        if (result == AdbRootResult::Applied || result == AdbRootResult::Failed)
            PublishAdbRootApplyStatus(request, enabled,
                                      result == AdbRootResult::Applied ? "active" : "failed");
        waiting_for_adb = false;
        if (!enabled && result == AdbRootResult::Applied && MatchesAdbRootRequest(request, false)) {
            if (unlink(SUI_SECLABEL_FILE) == 0)
                LOGI("ADB root off: removed %s", SUI_SECLABEL_FILE);
            unlink(SUI_SECLABEL_FILE ".tmp");
        }
        next_action.reset();
        return;
    }

    if (++attempts < kMaxAttempts) {
        const auto delay = std::chrono::seconds(1u << (attempts - 1));
        next_action = Clock::now() + delay;
    } else {
        next_action.reset();
        PublishAdbRootApplyStatus(request, enabled, "failed");
        LOGW("ADB root %s remains unresolved after %u attempts",
             enabled ? "preparation" : "revocation", attempts);
    }
}

int OpenSupervisorLock() {
    return open(SUI_DATA_DIR "/supervisor.lock", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
}

void RemoveLegacyRootFiles() {
    for (const char* name : {"logcat.pid", "shell_dir_name"}) {
        const std::string path = std::string(SUI_DATA_DIR) + "/" + name;
        if (unlink(path.c_str()) == 0)
            LOGI("removed legacy file %s", path.c_str());
    }
}

bool ModulePaused(const std::string& module) {
    // Do not treat a temporarily absent module directory as disabled: KernelSU
    // replaces it while applying an update.
    // Both markers are reversible until the actual uninstall script runs.
    return access((module + "/disable").c_str(), F_OK) == 0 ||
           access((module + "/remove").c_str(), F_OK) == 0;
}

Process CurrentInjectedSystemServer() {
    // The root companion records a successful preServerSpecialize DEX handoff,
    // not Binder hook readiness. Matching PID alone is insufficient: soft
    // reboots reuse /data/adb but replace the system_server process.
    const std::string marker = read_small_file(SUI_SYSTEM_SERVER_ZYGISK_MARKER);
    const size_t first = marker.find('\n');
    const size_t second = first == std::string::npos ? first : marker.find('\n', first + 1);
    const size_t third = second == std::string::npos ? second : marker.find('\n', second + 1);
    if (first == std::string::npos || second == std::string::npos || third == std::string::npos ||
        third + 1 != marker.size())
        return {};

    std::string boot_id = read_small_file("/proc/sys/kernel/random/boot_id");
    while (!boot_id.empty() && (boot_id.back() == '\n' || boot_id.back() == '\r'))
        boot_id.pop_back();
    if (boot_id.empty() || marker.substr(0, first) != boot_id)
        return {};

    const std::string pid_text = marker.substr(first + 1, second - first - 1);
    if (pid_text.empty() || !std::all_of(pid_text.begin(), pid_text.end(),
                                         [](unsigned char c) { return c >= '0' && c <= '9'; }))
        return {};
    char* end = nullptr;
    errno = 0;
    long pid = strtol(pid_text.c_str(), &end, 10);
    if (errno || !end || *end || pid <= 0 || pid > INT_MAX)
        return {};

    Process process = InspectProcess(static_cast<pid_t>(pid), {{"system_server", 1000}});
    if (process.pid != pid || process.start_time.empty() ||
        process.start_time != marker.substr(second + 1, third - second - 1))
        return {};
    return process;
}

bool IsSupervisor(const Process& process, const std::string& module) {
    // Exclude --stop/--status and other applet invocations sharing argv[0].
    std::string expected = module + "/bin/sui_supervisor";
    expected.push_back('\0');
    expected += module;
    expected.push_back('\0');
    return read_small_file("/proc/" + std::to_string(process.pid) + "/cmdline") == expected;
}

enum class ExecutableState { Same, Changed, Unknown };

bool HoldsSupervisorLock(const Process& process, const struct stat& lock) {
    const std::string path = "/proc/" + std::to_string(process.pid) + "/fdinfo/";
    DIR* dir = opendir(path.c_str());
    if (!dir)
        return false;
    bool holds_lock = false;
    while (const auto* entry = readdir(dir)) {
        if (entry->d_name[0] == '.')
            continue;
        const std::string info = read_small_file(path + entry->d_name);
        for (size_t pos = info.find("\nlock:"); pos != std::string::npos;
             pos = info.find("\nlock:", pos + 1)) {
            int owner;
            unsigned device_major, device_minor;
            unsigned long long inode;
            if (sscanf(info.c_str() + pos + 1, "lock: %*u: FLOCK ADVISORY WRITE %d %x:%x:%llu",
                       &owner, &device_major, &device_minor, &inode) == 4 &&
                owner == process.pid && device_major == major(lock.st_dev) &&
                device_minor == minor(lock.st_dev) && inode == lock.st_ino) {
                holds_lock = true;
                break;
            }
        }
        if (holds_lock)
            break;
    }
    closedir(dir);
    return holds_lock;
}

ExecutableState InspectSupervisorExecutable(const Process& process, const std::string& module) {
    const std::string path = module + "/bin/sui";
    const std::string proc_exe = "/proc/" + std::to_string(process.pid) + "/exe";
    char link[PATH_MAX];
    ssize_t size = readlink(proc_exe.c_str(), link, sizeof(link) - 1);
    if (size < 0) {
        PLOGE("cannot read supervisor executable for pid %d", process.pid);
        return ExecutableState::Unknown;
    }
    if (size == static_cast<ssize_t>(sizeof(link) - 1)) {
        LOGE("supervisor executable path is too long for pid %d", process.pid);
        return ExecutableState::Unknown;
    }
    link[size] = '\0';
    const std::string running_path(link);
    if (running_path != path && running_path != path + " (deleted)") {
        LOGE("unexpected supervisor executable for pid %d: %s", process.pid, link);
        return ExecutableState::Unknown;
    }

    struct stat running{};
    struct stat installed{};
    if (stat(proc_exe.c_str(), &running) != 0 || stat(path.c_str(), &installed) != 0) {
        PLOGE("cannot stat supervisor executable for pid %d", process.pid);
        return ExecutableState::Unknown;
    }
    if (!S_ISREG(running.st_mode) || !S_ISREG(installed.st_mode)) {
        LOGE("supervisor executable is not a regular file for pid %d", process.pid);
        return ExecutableState::Unknown;
    }
    return running.st_dev == installed.st_dev && running.st_ino == installed.st_ino
               ? ExecutableState::Same
               : ExecutableState::Changed;
}

// A soft reboot can restart service.sh without terminating the previous
// supervisor. Replace it only when the installed executable has changed.
int AcquireSupervisorLock(int fd, const std::string& module) {
    if (flock(fd, LOCK_EX | LOCK_NB) == 0)
        return 0;
    if (errno != EWOULDBLOCK)
        return 1;

    struct stat lock{};
    if (fstat(fd, &lock) != 0) {
        PLOGE("cannot inspect supervisor lock");
        return 1;
    }
    bool takeover = false;
    auto next_log = Clock::now() + kTakeoverLogInterval;
    const auto deadline = Clock::now() + kStopTimeout;
    while (!stopping) {
        std::vector<Process> processes;
        if (!FindProcesses({{module + "/bin/sui_supervisor", 0}}, processes)) {
            LOGE("cannot inspect running supervisors while lock is occupied");
            return 1;
        }
        for (const auto& process : processes) {
            if (process.pid == getpid() || !IsSupervisor(process, module))
                continue;
            // A matching invocation can be a waiter, and an inherited descriptor can
            // still show its original acquirer's PID. Require both the descriptor's
            // exact flock and its acquiring PID before trusting this instance.
            if (!HoldsSupervisorLock(process, lock) || !SameProcess(process))
                continue;
            const auto state = InspectSupervisorExecutable(process, module);
            if (!HoldsSupervisorLock(process, lock) || !SameProcess(process))
                continue;
            switch (state) {
                case ExecutableState::Same:
                    LOGI(
                        "supervisor retained incoming_pid=%d owner_pid=%d "
                        "owner_start=%s",
                        getpid(), process.pid, process.start_time.c_str());
                    return 2;
                case ExecutableState::Unknown:
                    return 1;
                case ExecutableState::Changed:
                    if (!takeover) {
                        LOGI("updated supervisor detected; retiring previous instance");
                        takeover = true;
                    }
                    SignalProcess(process, SIGTERM);
                    break;
            }
        }

        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            if (takeover)
                LOGI("previous supervisor released lock; taking over");
            return 0;
        }
        if (errno != EWOULDBLOCK)
            return 1;
        if (Clock::now() >= deadline) {
            LOGE("%s", takeover ? "retiring supervisor did not release its lock"
                                : "supervisor lock is held without a verifiable owner");
            return 1;
        }
        if (Clock::now() >= next_log) {
            LOGW("waiting for %s supervisor to release lock", takeover ? "retiring" : "existing");
            next_log = Clock::now() + kTakeoverLogInterval;
        }
        usleep(250000);
    }
    return 1;
}

int RunSupervisor(const std::string& module) {
    struct sigaction action{};
    action.sa_handler = OnSignal;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, nullptr);
    sigaction(SIGINT, &action, nullptr);
    // Explicitly retain child exit status even if the calling shell ignored SIGCHLD.
    signal(SIGCHLD, SIG_DFL);
    LOGI("supervisor entry pid=%d ppid=%d missing=%s", getpid(), getppid(),
         MissingRuntimeEnv().c_str());
    if (!EnsureDirectory(SUI_DATA_DIR, 0700, 0, 0))
        return 1;
    ScopedFd lock(OpenSupervisorLock());
    if (lock.get() < 0)
        return 1;
    int lock_result = AcquireSupervisorLock(lock.get(), module);
    if (lock_result != 0)
        return lock_result == 2 ? 0 : 1;
    LOGI("supervisor lock-acquired pid=%d", getpid());
    RemoveLegacyRootFiles();
    if (stopping) {
        // A previous supervisor may have died while leaving a server pair behind.
        return StopNamedPair() ? 0 : 1;
    }

    // Current-boot DEX paths are owned by system_server; remove only verified old ones.
    sui::legacy::PruneStaleDexRuntimes();
    ScopedFd adbd_control(CreateAdbdControlSocket());
    if (adbd_control.get() < 0)
        PLOGE("create adbd ZN control socket");
    pid_t collector = -1;
    EnsureLogCollector(module, collector);
    Metadata ui, settings;
    bool packages_ready = ReadPackagesMetadata(SUI_PACKAGES_FILE, ui, settings);
    MetadataRefresh refresh;
    ServerPair pair;
    std::vector<PendingRestart> pending_restarts;
    auto next_refresh = Clock::now();
    auto next_start = Clock::now();
    auto next_pair_check = Clock::now();
    auto next_packages_check = Clock::now();
    auto next_log = Clock::now() + std::chrono::seconds(30);
    auto next_injection_log = Clock::now();
    unsigned backoff = 1;
    bool paused = ModulePaused(module);
    Process active_system_server;
    LOGI("supervisor started for %s", module.c_str());
    if (paused) {
        LOGI("Sui module inactive; retaining supervisor without servers");
        if (!StopNamedPair())
            LOGW("could not stop residual Sui servers while inactive");
    }
    std::optional<bool> last_adb_root_enabled;
    std::string last_adb_root_request;
    std::optional<Clock::time_point> next_adb_root_action;
    unsigned adb_root_attempts = 0;
    bool waiting_for_adb = false;
    std::optional<PendingAdbRoot> pending_adb_root;
    std::optional<AdbdControlSession> adbd_session;
    bool resumed_pending = false;
    bool wait_tick_active = false;
    bool in_supervise = false;

    auto update_pause = [&]() {
        const bool now_paused = ModulePaused(module);
        if (now_paused == paused)
            return;
        paused = now_paused;
        if (paused) {
            LOGI("Sui module disabled or pending removal; pausing servers");
            pending_restarts.clear();
        } else {
            LOGI("Sui module enabled or removal cancelled; resuming servers");
            resumed_pending = true;
            next_start = Clock::now();
            next_refresh = Clock::now();
            backoff = 1;
        }
    };

    auto supervise_servers = [&](bool during_wait) {
        if (in_supervise)
            return;
        in_supervise = true;
        // A complete framework restart can occur between two valid marker reads.
        auto current = CurrentInjectedSystemServer();
        if (active_system_server.pid > 0 &&
            (active_system_server.pid != current.pid ||
             active_system_server.start_time != current.start_time)) {
            LOGW("system_server handoff changed (%d/%s -> %d/%s); stopping Sui servers",
                 active_system_server.pid, active_system_server.start_time.c_str(), current.pid,
                 current.start_time.c_str());
            active_system_server = {};
            pending_restarts.clear();
        }
        if (active_system_server.pid < 0) {
            // Finish draining the previous group before adopting a new handoff.
            CancelMetadataRefresh(refresh, during_wait);
            StopOwnedPair(pair);
            if (current.pid < 0 && Clock::now() >= next_injection_log) {
                LOGW("waiting for Zygisk injection in current system_server; not starting servers");
                next_injection_log = Clock::now() + std::chrono::seconds(30);
            }
            if (current.pid < 0 || pair.pid > 0) {
                in_supervise = false;
                return;
            }
            active_system_server = std::move(current);
            LOGI("system_server handoff pid=%d supervisor=%d missing=%s", active_system_server.pid,
                 getpid(), MissingRuntimeEnv().c_str());
            RestoreRuntimeEnv();
            LOGI("runtime environment after restore missing=%s", MissingRuntimeEnv().c_str());
            next_refresh = Clock::now();
            next_start = Clock::now();
            backoff = 1;
        }
        if (PollMetadataRefresh(refresh, ui, settings, pending_restarts, pair, packages_ready,
                                during_wait))
            next_refresh = Clock::now() + std::chrono::seconds(packages_ready ? 300 : 30);
        // Keep the last identities for comparison, but never launch from a known bad file.
        if (!during_wait && packages_ready &&
            (Clock::now() >= next_packages_check || (pair.pid < 0 && Clock::now() >= next_start))) {
            next_packages_check = Clock::now() + std::chrono::seconds(5);
            Metadata disk_ui, disk_settings;
            if (!ReadPackagesMetadata(SUI_PACKAGES_FILE, disk_ui, disk_settings) ||
                !SameMetadata(ui, disk_ui) || !SameMetadata(settings, disk_settings)) {
                LOGW(
                    "package metadata invalid or changed; stopping servers and scheduling refresh");
                packages_ready = false;
                pending_restarts.clear();
                StopOwnedPair(pair);
                next_refresh = Clock::now();
            }
        }
        if (stopping) {
            in_supervise = false;
            return;
        }
        PollPendingRestarts(pending_restarts);
        if (refresh.pid < 0 && Clock::now() >= next_refresh) {
            StartMetadataRefresh(module, refresh);
            next_refresh = Clock::now() + std::chrono::seconds(30);
        }
        if (pair.stop_started != Clock::time_point{}) {
            StopOwnedPair(pair);
        } else if (pair.pid > 0 && Clock::now() >= next_pair_check) {
            const auto leader = PollLeaderStatus(pair.pid);
            const bool leader_unavailable = leader.state != LeaderStatus::NoExitObserved;
            if (!leader_unavailable && PairAlive(pair.pid)) {
                if (!pair.running)
                    LOGI(
                        "Sui process pair is running (Binder readiness is managed by the servers)");
                pair.running = true;
                backoff = 1;
            } else if (pair.running || leader_unavailable ||
                       Clock::now() - pair.started >= kPairStartupTimeout) {
                LogPairUnavailable(pair, leader, backoff);
                StopOwnedPair(pair);
                next_start = Clock::now() + std::chrono::seconds(backoff);
                backoff = std::min(backoff * 2, 60u);
            }
            // A live launcher without both final app_process names is still starting.
            next_pair_check = Clock::now() + std::chrono::seconds(pair.running ? 5 : 1);
        }
        // Pair launches and the log collector can block on cleanup; defer them to the
        // main loop so a wait tick never extends the wait timeout.
        if (!during_wait && !stopping && pair.pid < 0 && packages_ready &&
            Clock::now() >= next_start) {
            // Retire any named pair left by an older supervisor before owning a new launch.
            if (StopNamedPair() && !stopping) {
                const std::string binary = module + "/bin/sui";
                pair.pid = Spawn({binary, module, "--foreground"}, true);
                pair.started = Clock::now();
                next_pair_check = pair.started;
                LOGI("starting Sui process pair (pid=%d)", pair.pid);
            }
            if (pair.pid < 0) {
                next_start = Clock::now() + std::chrono::seconds(backoff);
                backoff = std::min(backoff * 2, 60u);
            }
        }
        if (!during_wait && !stopping && Clock::now() >= next_log) {
            next_log = Clock::now() + std::chrono::seconds(30);
            EnsureLogCollector(module, collector);
        }
        in_supervise = false;
    };

    // WaitChild polls every 100 ms. Reuse those polls for pause handling and
    // root/shell supervision so synchronous helper waits do not defer them.
    auto wait_tick = [&]() {
        if (wait_tick_active)
            return;
        wait_tick_active = true;
        update_pause();
        if (stopping) {
            wait_tick_active = false;
            return;
        }
        if (paused) {
            // Draining a stopped pair advances one step per call.
            CancelMetadataRefresh(refresh, true);
            StopOwnedPair(pair);
        } else {
            supervise_servers(true);
        }
        wait_tick_active = false;
    };
    g_supervisor_wait_tick = wait_tick;

    while (!stopping || pair.pid > 0) {
        if (stopping) {
            // Keep the supervisor lock while the owned group drains. --stop may
            // time out, but no replacement supervisor can start meanwhile.
            CancelMetadataRefresh(refresh);
            StopOwnedPair(pair);
            if (pair.pid > 0)
                sleep(1);
            continue;
        }
        update_pause();
        const bool resumed = resumed_pending;
        resumed_pending = false;
        const auto adbd_result = ServeAdbdControl(adbd_control.get(), module, 0, adbd_session);
        ReconcileAdbRoot(adbd_control.get(), module, paused, resumed, last_adb_root_enabled,
                         last_adb_root_request, next_adb_root_action, adb_root_attempts,
                         waiting_for_adb, pending_adb_root, adbd_result, adbd_session);
        if (paused) {
            // Keep the lock and finish draining our children. Removing both
            // markers restarts the pair without another service.sh event.
            CancelMetadataRefresh(refresh);
            StopOwnedPair(pair);
        } else {
            supervise_servers(false);
        }
        if (!stopping)
            sleep(1);
    }
    g_supervisor_wait_tick = nullptr;
    CancelMetadataRefresh(refresh);
    KillAndReapChild(collector);
    return 0;
}

bool WaitForLock(int fd, const std::function<void()>& on_wait = {}) {
    if (fd < 0)
        return false;
    auto deadline = Clock::now() + kStopTimeout;
    while (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if ((errno != EWOULDBLOCK && errno != EINTR) || Clock::now() >= deadline)
            return false;
        if (on_wait)
            on_wait();
        usleep(100000);
    }
    return true;
}

int StopSupervisor(const std::string& module) {
    if (!EnsureDirectory(SUI_DATA_DIR, 0700, 0, 0))
        return 1;
    ScopedFd lock(OpenSupervisorLock());
    if (lock.get() < 0)
        return 1;
    if (!WaitForLock(lock.get(), [&] {
            std::vector<Process> processes;
            if (FindProcesses({{module + "/bin/sui_supervisor", 0}}, processes))
                for (const auto& process : processes)
                    if (process.pid != getpid() && IsSupervisor(process, module))
                        SignalProcess(process, SIGTERM);
        })) {
        LOGE("cannot acquire supervisor lock; refusing unsynchronized cleanup");
        return 1;
    }
    if (!StopNamedPair()) {
        LOGE("could not stop the remaining Sui servers");
        return 1;
    }
    char logcat[] = "sui_logcat";
    char stop[] = "stop";
    char directory[] = SUI_DATA_DIR;
    char* log_args[] = {logcat, stop, directory, nullptr};
    int rc = sui_logcat_main(3, log_args);
    // Keep the supervisor lock until the log reader has released its own lock.
    ScopedFd log_lock(open(SUI_LOGCAT_LOCK, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!WaitForLock(log_lock.get()))
        rc = 1;
    return rc;
}
}  // namespace

int run_sui_supervisor_main(int argc, char** argv) {
    if (argc < 2)
        return 1;
    std::string module = argv[1];
    if (module.empty() || module[0] != '/')
        return 1;
    if (argc == 3 && strcmp(argv[2], "--status") == 0)
        return PairAlive() && CurrentInjectedSystemServer().pid > 0 ? 0 : 1;
    if (argc == 3 && strcmp(argv[2], "--prune-legacy-all") == 0) {
        sui::legacy::PruneStaleDexRuntimes(true);
        return 0;
    }
    if (argc == 3 && strcmp(argv[2], "--stop") == 0)
        return StopSupervisor(module);
    if (argc != 2)
        return 1;
    return RunSupervisor(module);
}

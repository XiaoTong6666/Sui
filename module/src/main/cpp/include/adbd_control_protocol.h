#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <sys/socket.h>
#include <type_traits>

namespace sui::adbd::control {

inline constexpr char kSocketName[] = "sui.adbd.control.v1";
inline constexpr uint32_t kMagic = 0x53414442;
inline constexpr uint16_t kVersion = 1;
inline constexpr size_t kRequestSize = 37;
inline constexpr size_t kRootLabelSize = 128;

enum class MessageType : uint16_t { Hello = 1, Policy = 2, Ready = 3 };
enum class Decision : uint32_t { Deny = 0, Allow = 1 };
enum class ReadyResult : uint32_t { NoHooks = 0, HooksInstalled = 1, HookFailed = 2 };

struct Header {
    uint32_t magic = kMagic;
    uint16_t version = kVersion;
    MessageType type{};
};

struct Hello {
    Header header{kMagic, kVersion, MessageType::Hello};
    uint64_t nonce = 0;
    uint64_t start_time = 0;
};

struct Policy {
    Header header{kMagic, kVersion, MessageType::Policy};
    uint64_t nonce = 0;
    uint64_t generation = 0;
    Decision decision = Decision::Deny;
    char request[kRequestSize]{};
    char root_label[kRootLabelSize]{};
};

struct Ready {
    Header header{kMagic, kVersion, MessageType::Ready};
    uint64_t nonce = 0;
    uint64_t generation = 0;
    ReadyResult result = ReadyResult::HookFailed;
    uint32_t failure = 0;
};

// Packets are copied verbatim over SOCK_SEQPACKET as sizeof(T).
static_assert(sizeof(Header) == 8);
static_assert(sizeof(Hello) == 24);
static_assert(sizeof(Ready) == 32);
static_assert(offsetof(Policy, request) == 28);
static_assert(offsetof(Policy, root_label) == 28 + kRequestSize);
static_assert(sizeof(Policy) >= offsetof(Policy, root_label) + kRootLabelSize);
static_assert(std::is_trivially_copyable_v<Header> && std::is_trivially_copyable_v<Hello> &&
              std::is_trivially_copyable_v<Policy> && std::is_trivially_copyable_v<Ready>);

inline bool ValidHeader(const Header& header, MessageType type) {
    return header.magic == kMagic && header.version == kVersion && header.type == type;
}

// SO_PEERSEC returns a NUL-terminated label unless the buffer is too small.
inline bool ReadPeerContext(int fd, char* context, size_t size) {
    socklen_t length = static_cast<socklen_t>(size);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERSEC, context, &length) != 0 || !length || length > size)
        return false;
    if (length == size && context[length - 1] != '\0')
        return false;
    context[length == size ? length - 1 : length] = '\0';
    return true;
}

template <typename T>
inline bool SendPacket(int fd, const T& packet) {
    ssize_t sent;
    do {
        sent = send(fd, &packet, sizeof(packet), MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    return sent == static_cast<ssize_t>(sizeof(packet));
}

template <typename T>
inline bool ReceivePacket(int fd, T& packet) {
    ssize_t received;
    do {
        received = recv(fd, &packet, sizeof(packet), MSG_TRUNC);
    } while (received < 0 && errno == EINTR);
    return received == static_cast<ssize_t>(sizeof(packet));
}

}  // namespace sui::adbd::control

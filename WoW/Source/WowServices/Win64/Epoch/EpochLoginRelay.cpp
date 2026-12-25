#if defined(WOWDECOMP_ARCH_64)

#include "WoW/Source/WowServices/Win64/Epoch/EpochLoginRelay.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <winreg.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <memory>
#include <chrono>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace
{
    constexpr DWORD kSmbiosProvider = 0x52534D42;
    constexpr char kEpochLoginHost[] = "game.project-epoch.org";
    constexpr char kEpochLoopbackAlias[] = "127.0.0.2";
    constexpr DWORD kMaxLogonPacketSize = 0x423;
    constexpr DWORD kIdentityExtensionSize = 37;

    void Log(const char* message, DWORD code = 0) noexcept
    {
        char buffer[512]{};
        if (code) sprintf_s(buffer, "[EpochRelay] %s (error %lu)\n", message, code);
        else sprintf_s(buffer, "[EpochRelay] %s\n", message);
        OutputDebugStringA(buffer);
        char path[MAX_PATH]{};
        if (GetModuleFileNameA(nullptr, path, MAX_PATH) && strrchr(path, '\\'))
        {
            *strrchr(path, '\\') = '\0';
            strcat_s(path, "\\Logs\\EpochRelay64.log");
            FILE* file = nullptr;
            if (fopen_s(&file, path, "a") == 0 && file)
            {
                SYSTEMTIME now{};
                GetLocalTime(&now);
                fprintf(file, "%02u:%02u:%02u.%03u %s", now.wHour, now.wMinute,
                    now.wSecond, now.wMilliseconds, buffer);
                fclose(file);
            }
        }
    }

    void SecureClear(std::string& value) noexcept
    {
        if (!value.empty()) SecureZeroMemory(&value[0], value.size());
        value.clear();
    }

    bool IsHex(unsigned char value) noexcept
    {
        return (value >= '0' && value <= '9') ||
            (value >= 'a' && value <= 'f') ||
            (value >= 'A' && value <= 'F');
    }

    char LowerHex(unsigned char value) noexcept
    {
        if (value >= 'A' && value <= 'F')
            return static_cast<char>(value - 'A' + 'a');
        return static_cast<char>(value);
    }

    bool NormalizeGuidText(const char* input, size_t inputLength, std::string& output)
    {
        output.clear();
        output.reserve(32);
        for (size_t i = 0; i < inputLength; ++i)
        {
            const unsigned char ch = static_cast<unsigned char>(input[i]);
            if (ch == '-' || ch == '{' || ch == '}')
                continue;
            if (!IsHex(ch))
            {
                output.clear();
                return false;
            }
            output.push_back(LowerHex(ch));
        }
        if (output.size() != 32)
        {
            output.clear();
            return false;
        }
        return true;
    }

    bool ReadSmbiosUuid(std::string& normalized)
    {
        normalized.clear();
        const UINT required = GetSystemFirmwareTable(kSmbiosProvider, 0, nullptr, 0);
        if (required < 8 || required > 1024 * 1024)
            return false;

        std::vector<std::uint8_t> table(required);
        const UINT received = GetSystemFirmwareTable(kSmbiosProvider, 0, table.data(), required);
        if (received < 8 || received > required)
            return false;

        const std::uint8_t major = table[1];
        const std::uint8_t minor = table[2];
        const size_t tableLength = std::min<size_t>(received, 8u +
            (static_cast<size_t>(table[4]) |
             (static_cast<size_t>(table[5]) << 8) |
             (static_cast<size_t>(table[6]) << 16) |
             (static_cast<size_t>(table[7]) << 24)));

        size_t offset = 8;
        while (offset + 4 <= tableLength)
        {
            const std::uint8_t type = table[offset];
            const std::uint8_t length = table[offset + 1];
            if (length < 4 || offset + length > tableLength)
                break;

            if (type == 1 && length >= 24)
            {
                std::array<std::uint8_t, 16> uuid{};
                std::memcpy(uuid.data(), table.data() + offset + 8, uuid.size());

                bool allZero = true;
                bool allFF = true;
                for (std::uint8_t byte : uuid)
                {
                    allZero = allZero && byte == 0;
                    allFF = allFF && byte == 0xFF;
                }

                if (!allZero && !allFF)
                {
                    // SMBIOS 2.6+ UUID fields use GUID byte order for the first 4/2/2 bytes.
                    if (major > 2 || (major == 2 && minor >= 6))
                    {
                        std::swap(uuid[0], uuid[3]);
                        std::swap(uuid[1], uuid[2]);
                        std::swap(uuid[4], uuid[5]);
                        std::swap(uuid[6], uuid[7]);
                    }

                    static constexpr char hex[] = "0123456789abcdef";
                    normalized.resize(32);
                    for (size_t i = 0; i < uuid.size(); ++i)
                    {
                        normalized[i * 2] = hex[(uuid[i] >> 4) & 0x0F];
                        normalized[i * 2 + 1] = hex[uuid[i] & 0x0F];
                    }
                    return true;
                }
            }

            size_t next = offset + length;
            while (next + 1 < tableLength && !(table[next] == 0 && table[next + 1] == 0))
                ++next;
            if (next + 1 >= tableLength)
                break;
            offset = next + 2;
        }
        return false;
    }

    bool ReadMachineGuid(std::string& normalized)
    {
        normalized.clear();
        HKEY key = nullptr;
        if (RegOpenKeyExA(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Cryptography",
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &key) != ERROR_SUCCESS)
            return false;

        char value[256]{};
        DWORD type = 0;
        DWORD bytes = sizeof(value);
        const LONG result = RegQueryValueExA(
            key,
            "MachineGuid",
            nullptr,
            &type,
            reinterpret_cast<BYTE*>(value),
            &bytes);
        RegCloseKey(key);

        if (result != ERROR_SUCCESS || type != REG_SZ || bytes == 0)
        {
            SecureZeroMemory(value, sizeof(value));
            return false;
        }

        const size_t length = strnlen_s(value, sizeof(value));
        const bool ok = NormalizeGuidText(value, length, normalized);
        SecureZeroMemory(value, sizeof(value));
        return ok;
    }

    bool MakeIdentity(std::uint8_t& sourceType, std::array<std::uint8_t, 32>& digest)
    {
        std::string identifier;
        std::string prefix;
        if (ReadSmbiosUuid(identifier))
        {
            sourceType = 1;
            prefix = "ProjectEpoch/HWID/v1/SMBIOS-UUID/";
        }
        else if (ReadMachineGuid(identifier))
        {
            sourceType = 2;
            prefix = "ProjectEpoch/HWID/v1/INSTALLATION/";
        }
        else
        {
            return false;
        }

        std::string input = prefix + identifier;
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        BCRYPT_HASH_HANDLE hash = nullptr;
        DWORD objectLength = 0;
        DWORD propertyLength = 0;
        NTSTATUS status = BCryptOpenAlgorithmProvider(
            &algorithm,
            BCRYPT_SHA256_ALGORITHM,
            nullptr,
            0);
        if (!BCRYPT_SUCCESS(status))
        {
            SecureClear(input);
            SecureClear(identifier);
            return false;
        }

        status = BCryptGetProperty(
            algorithm,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&objectLength),
            sizeof(objectLength),
            &propertyLength,
            0);

        std::vector<std::uint8_t> hashObject;
        if (BCRYPT_SUCCESS(status) && objectLength)
            hashObject.resize(objectLength);

        if (BCRYPT_SUCCESS(status))
        {
            status = BCryptCreateHash(
                algorithm,
                &hash,
                hashObject.data(),
                static_cast<ULONG>(hashObject.size()),
                nullptr,
                0,
                0);
        }
        if (BCRYPT_SUCCESS(status))
        {
            status = BCryptHashData(
                hash,
                reinterpret_cast<PUCHAR>(&input[0]),
                static_cast<ULONG>(input.size()),
                0);
        }
        if (BCRYPT_SUCCESS(status))
        {
            status = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
        }

        if (hash)
            BCryptDestroyHash(hash);
        if (algorithm)
            BCryptCloseAlgorithmProvider(algorithm, 0);
        if (!hashObject.empty())
            SecureZeroMemory(hashObject.data(), hashObject.size());
        SecureClear(input);
        SecureClear(identifier);
        const bool ok = BCRYPT_SUCCESS(status);
        if (!ok)
            SecureZeroMemory(digest.data(), digest.size());
        return ok;
    }


    struct IdentityFrame
    {
        std::array<std::uint8_t, kIdentityExtensionSize> bytes{};

        bool Initialize()
        {
            std::uint8_t sourceType = 0;
            std::array<std::uint8_t, 32> digest{};
            if (!MakeIdentity(sourceType, digest))
                return false;

            bytes[0] = 'E';
            bytes[1] = 'H';
            bytes[2] = 'W';
            bytes[3] = '1';
            bytes[4] = sourceType;
            std::memcpy(bytes.data() + 5, digest.data(), digest.size());
            SecureZeroMemory(digest.data(), digest.size());
            return true;
        }
    };



    bool ParseEndpoint(const char* input, std::string& host, std::uint16_t& port,
        std::uint16_t defaultPort)
    {
        host.clear();
        port = defaultPort;
        if (!input || !*input) return false;
        std::string value(input);
        const size_t colon = value.rfind(':');
        if (colon != std::string::npos)
        {
            host = value.substr(0, colon);
            const std::string portText = value.substr(colon + 1);
            if (host.empty() || portText.empty()) return false;
            char* end = nullptr;
            const unsigned long parsed = std::strtoul(portText.c_str(), &end, 10);
            if (!end || *end || parsed == 0 || parsed > 65535) return false;
            port = static_cast<std::uint16_t>(parsed);
        }
        else host = value;
        return !host.empty();
    }

    SOCKET CreateListener(std::uint16_t& port)
    {
        port = 0;
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return INVALID_SOCKET;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == SOCKET_ERROR ||
            listen(s, SOMAXCONN) == SOCKET_ERROR)
        {
            int e = WSAGetLastError(); closesocket(s); WSASetLastError(e); return INVALID_SOCKET;
        }
        int n = sizeof(a);
        if (getsockname(s, reinterpret_cast<sockaddr*>(&a), &n) == SOCKET_ERROR)
        {
            int e = WSAGetLastError(); closesocket(s); WSASetLastError(e); return INVALID_SOCKET;
        }
        u_long nonblocking = 1;
        if (ioctlsocket(s, FIONBIO, &nonblocking) == SOCKET_ERROR)
        {
            int e = WSAGetLastError(); closesocket(s); WSASetLastError(e); return INVALID_SOCKET;
        }
        port = ntohs(a.sin_port);
        return s;
    }

    bool SendAll(SOCKET s, const std::uint8_t* data, size_t size)
    {
        size_t sent = 0;
        while (sent < size)
        {
            int n = send(s, reinterpret_cast<const char*>(data + sent),
                static_cast<int>((std::min)(size - sent, static_cast<size_t>(INT_MAX))), 0);
            if (n == SOCKET_ERROR)
            {
                if (WSAGetLastError() == WSAEINTR) continue;
                return false;
            }
            if (!n) return false;
            sent += static_cast<size_t>(n);
        }
        return true;
    }

    bool ReceiveExact(SOCKET s, std::uint8_t* data, size_t size)
    {
        size_t received = 0;
        while (received < size)
        {
            int n = recv(s, reinterpret_cast<char*>(data + received),
                static_cast<int>((std::min)(size - received, static_cast<size_t>(INT_MAX))), 0);
            if (n == SOCKET_ERROR)
            {
                if (WSAGetLastError() == WSAEINTR) continue;
                return false;
            }
            if (!n) return false;
            received += static_cast<size_t>(n);
        }
        return true;
    }

    SOCKET ConnectRemote(const std::string& host, std::uint16_t port)
    {
        char service[8]{};
        sprintf_s(service, "%u", static_cast<unsigned>(port));
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* list = nullptr;
        const int resolveError = getaddrinfo(host.c_str(), service, &hints, &list);
        if (resolveError != 0)
        {
            Log("Remote DNS resolution failed.", static_cast<DWORD>(resolveError));
            WSASetLastError(resolveError);
            return INVALID_SOCKET;
        }
        SOCKET result = INVALID_SOCKET;
        for (addrinfo* p = list; p; p = p->ai_next)
        {
            SOCKET candidate = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (candidate == INVALID_SOCKET) continue;
            DWORD timeout = 10000;
            setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            if (connect(candidate, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0)
            {
                result = candidate;
                break;
            }
            const int error = WSAGetLastError();
            Log("Remote TCP connect failed.", static_cast<DWORD>(error));
            closesocket(candidate);
            WSASetLastError(error);
        }
        const int lastError = WSAGetLastError();
        freeaddrinfo(list);
        if (result == INVALID_SOCKET) WSASetLastError(lastError);
        return result;
    }

    bool IsExistingIdentity(const std::vector<std::uint8_t>& packet, size_t offset)
    {
        if (offset + kIdentityExtensionSize > packet.size()) return false;
        const auto* p = packet.data() + offset;
        if (std::memcmp(p, "EHW1", 4) != 0 || (p[4] != 1 && p[4] != 2)) return false;
        std::uint8_t aggregate = 0;
        for (size_t i = 5; i < kIdentityExtensionSize; ++i) aggregate |= p[i];
        return aggregate != 0;
    }

    bool ForwardLoginPacket(SOCKET local, SOCKET remote, const IdentityFrame& identity)
    {
        std::vector<std::uint8_t> packet(4);
        if (!ReceiveExact(local, packet.data(), packet.size())) { Log("Login header read failed.", WSAGetLastError()); return false; }
        char headerMessage[128]{};
        sprintf_s(headerMessage, "Login header received: opcode=0x%02X length=%u.", packet[0],
            static_cast<unsigned>(packet[2]) | (static_cast<unsigned>(packet[3]) << 8));
        Log(headerMessage);
        if (packet[0] != 0x00 && packet[0] != 0x02) return SendAll(remote, packet.data(), packet.size());
        const std::uint16_t body = static_cast<std::uint16_t>(packet[2]) |
            (static_cast<std::uint16_t>(packet[3]) << 8);
        const size_t total = static_cast<size_t>(body) + 4;
        if (total < 0x22 || total > kMaxLogonPacketSize) return SendAll(remote, packet.data(), packet.size());
        packet.resize(total);
        if (!ReceiveExact(local, packet.data() + 4, total - 4)) { Log("Login body read failed.", WSAGetLastError()); return false; }

        const std::uint8_t challengeLength = packet[0x21];
        const size_t identityOffset = static_cast<size_t>(0x22) + challengeLength;
        if (identityOffset > packet.size()) { Log("Login identity offset outside packet."); return SendAll(remote, packet.data(), packet.size()); }

        // The reference x86 packet places EHW1 immediately after the challenge,
        // not at the end of the packet.
        if (!IsExistingIdentity(packet, identityOffset))
        {
            if (body > 0xFFFFu - kIdentityExtensionSize) return false;
            packet[2] = static_cast<std::uint8_t>((body + kIdentityExtensionSize) & 0xff);
            packet[3] = static_cast<std::uint8_t>((body + kIdentityExtensionSize) >> 8);
            packet.insert(packet.begin() + static_cast<std::ptrdiff_t>(identityOffset),
                identity.bytes.begin(), identity.bytes.end());
        }
        return SendAll(remote, packet.data(), packet.size());
    }

    void PumpTcp(SOCKET local, SOCKET remote)
    {
        bool localOpen = true, remoteOpen = true;
        std::array<std::uint8_t, 16 * 1024> buffer{};
        while (localOpen || remoteOpen)
        {
            fd_set reads;
            FD_ZERO(&reads);
            if (localOpen) FD_SET(local, &reads);
            if (remoteOpen) FD_SET(remote, &reads);
            timeval timeout{0, 250000};
            const int ready = select(0, &reads, nullptr, nullptr, &timeout);
            if (ready == SOCKET_ERROR) { Log("Relay select failed.", WSAGetLastError()); break; }
            if (!ready) continue;

            if (localOpen && FD_ISSET(local, &reads))
            {
                int n = recv(local, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
                if (n <= 0) {
                    if (n == 0) Log("Client closed TCP stream.");
                    else Log("Client receive failed.", WSAGetLastError());
                    localOpen = false; shutdown(remote, SD_SEND);
                }
                else
                {
                    char message[96]{};
                    sprintf_s(message, "Client -> remote: %d bytes.", n);
                    Log(message);
                    if (!SendAll(remote, buffer.data(), static_cast<size_t>(n))) { Log("Send to remote failed.", WSAGetLastError()); break; }
                }
            }
            if (remoteOpen && FD_ISSET(remote, &reads))
            {
                int n = recv(remote, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0);
                if (n <= 0) {
                    if (n == 0) Log("Remote closed TCP stream.");
                    else Log("Remote receive failed.", WSAGetLastError());
                    remoteOpen = false; shutdown(local, SD_SEND);
                }
                else
                {
                    char message[96]{};
                    sprintf_s(message, "Remote -> client: %d bytes.", n);
                    Log(message);
                    if (!SendAll(local, buffer.data(), static_cast<size_t>(n))) { Log("Send to client failed.", WSAGetLastError()); break; }
                }
            }
        }
    }

    struct Worker
    {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> finished;
    };

    class RelayState
    {
    public:
        bool Start(const std::string& loginHost, std::uint16_t& localPort)
        {
            std::lock_guard<std::mutex> guard(mutex);
            if (started) { localPort = loginPort; return true; }
            WSADATA data{};
            int wsa = WSAStartup(MAKEWORD(2, 2), &data);
            if (wsa != 0) { Log("WSAStartup failed.", static_cast<DWORD>(wsa)); return false; }
            wsaStarted = true;
            if (!identity.Initialize()) { Log("Could not calculate Epoch EHW1 identity."); StopLocked(); return false; }
            loginHostName = loginHost;
            loginListener = CreateListener(loginPort);
            worldListener = CreateListener(worldPort);
            if (loginListener == INVALID_SOCKET || worldListener == INVALID_SOCKET)
            {
                Log("Could not create local TCP listeners.", WSAGetLastError());
                StopLocked();
                return false;
            }
            stopping.store(false);
            try
            {
                loginAccept = std::thread([this] { AcceptLoop(loginListener, true); });
                worldAccept = std::thread([this] { AcceptLoop(worldListener, false); });
            }
            catch (...)
            {
                Log("Could not start TCP accept workers.");
                stopping.store(true);
                if (loginAccept.joinable()) loginAccept.join();
                if (worldAccept.joinable()) worldAccept.join();
                StopLocked();
                return false;
            }
            started = true;
            localPort = loginPort;
            std::call_once(exitRegistration, [] { std::atexit([] { Get().Stop(); }); });
            char message[160]{};
            sprintf_s(message, "Raw TCP listeners ready (login=%u, world=%u).", loginPort, worldPort);
            Log(message);
            return true;
        }

        bool IsStarted()
        {
            std::lock_guard<std::mutex> guard(mutex);
            return started && !stopping.load();
        }

        bool SetWorldEndpoint(std::uint32_t address, std::uint16_t port, std::uint16_t& localPort)
        {
            if (!address || !port) return false;
            in_addr ip{};
            ip.s_addr = address;
            char host[INET_ADDRSTRLEN]{};
            if (!InetNtopA(AF_INET, &ip, host, sizeof(host))) return false;
            std::lock_guard<std::mutex> guard(endpointMutex);
            worldHostName = host;
            worldRemotePort = port;
            localPort = worldPort;
            return started && !stopping.load();
        }

        void Stop() noexcept
        {
            std::lock_guard<std::mutex> guard(mutex);
            if (!started && !wsaStarted) return;
            stopping.store(true);
            if (loginListener != INVALID_SOCKET) { closesocket(loginListener); loginListener = INVALID_SOCKET; }
            if (worldListener != INVALID_SOCKET) { closesocket(worldListener); worldListener = INVALID_SOCKET; }
            {
                std::lock_guard<std::mutex> activeGuard(activeMutex);
                for (SOCKET s : activeSockets) shutdown(s, SD_BOTH);
            }
            if (loginAccept.joinable()) loginAccept.join();
            if (worldAccept.joinable()) worldAccept.join();
            {
                std::lock_guard<std::mutex> workerGuard(workersMutex);
                for (auto& worker : workers) if (worker.thread.joinable()) worker.thread.join();
                workers.clear();
            }
            if (wsaStarted) { WSACleanup(); wsaStarted = false; }
            started = false;
            loginPort = worldPort = 0;
            SecureZeroMemory(&identity, sizeof(identity));
        }

    private:
        static RelayState& Get()
        {
            static RelayState* state = new RelayState();
            return *state;
        }
        friend void ShutdownRelay();

        void StopLocked() noexcept
        {
            if (loginListener != INVALID_SOCKET) { closesocket(loginListener); loginListener = INVALID_SOCKET; }
            if (worldListener != INVALID_SOCKET) { closesocket(worldListener); worldListener = INVALID_SOCKET; }
            if (wsaStarted) { WSACleanup(); wsaStarted = false; }
            loginPort = worldPort = 0;
        }

        void AcceptLoop(SOCKET listener, bool login) noexcept
        {
            while (!stopping.load())
            {
                SOCKET accepted = accept(listener, nullptr, nullptr);
                if (accepted == INVALID_SOCKET)
                {
                    if (stopping.load()) break;
                    const int error = WSAGetLastError();
                    if (error != WSAEWOULDBLOCK && error != WSAEINTR)
                        Log("TCP accept failed.", static_cast<DWORD>(error));
                    ReapWorkers();
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                    continue;
                }
                // Accepted sockets inherit the listener's nonblocking mode.
                // The worker uses blocking ReceiveExact/SendAll and select for pumping.
                u_long blocking = 0;
                if (ioctlsocket(accepted, FIONBIO, &blocking) == SOCKET_ERROR)
                {
                    Log("Could not set accepted socket to blocking mode.", WSAGetLastError());
                    closesocket(accepted);
                    continue;
                }
                std::string host;
                std::uint16_t port = 0;
                if (login) { host = "185.246.189.62"; port = 8085; }
                else
                {
                    std::lock_guard<std::mutex> guard(endpointMutex);
                    host = worldHostName;
                    port = worldRemotePort;
                }
                if (host.empty() || port == 0)
                {
                    closesocket(accepted);
                    Log("Rejected local world connection without a redirect endpoint.");
                    continue;
                }
                auto done = std::make_shared<std::atomic<bool>>(false);
                {
                    std::lock_guard<std::mutex> guard(activeMutex);
                    activeSockets.push_back(accepted);
                }
                {
                    std::lock_guard<std::mutex> workerGuard(workersMutex);
                    workers.push_back(Worker{std::thread([this, accepted, login, host, port, done] {
                    RunConnection(accepted, login, host, port);
                    {
                        std::lock_guard<std::mutex> guard(activeMutex);
                        auto it = std::find(activeSockets.begin(), activeSockets.end(), accepted);
                        if (it != activeSockets.end()) activeSockets.erase(it);
                    }
                    done->store(true);
                }), done});
                }
                ReapWorkers();
            }
            ReapWorkers();
        }

        void ReapWorkers()
        {
            std::lock_guard<std::mutex> workerGuard(workersMutex);
            auto it = workers.begin();
            while (it != workers.end())
            {
                if (it->finished->load())
                {
                    if (it->thread.joinable()) it->thread.join();
                    it = workers.erase(it);
                }
                else ++it;
            }
        }

        void RunConnection(SOCKET local, bool login, const std::string& host, std::uint16_t port)
        {
            char message[256]{};
            sprintf_s(message, "%s connecting to %s:%u.", login ? "Login" : "World", host.c_str(), port);
            Log(message);
            SOCKET remote = ConnectRemote(host, port);
            if (remote == INVALID_SOCKET)
            {
                Log("Could not connect to the configured Epoch TCP endpoint.", WSAGetLastError());
                shutdown(local, SD_BOTH); closesocket(local); return;
            }
            Log("Remote TCP connected.");
            bool ok = true;
            if (login) ok = ForwardLoginPacket(local, remote, identity);
            if (login) Log(ok ? "Initial login packet forwarded." : "Initial login packet forwarding failed.");
            if (ok) PumpTcp(local, remote);
            shutdown(local, SD_BOTH); shutdown(remote, SD_BOTH);
            closesocket(local); closesocket(remote);
        }

        std::mutex mutex, endpointMutex, activeMutex;
        std::once_flag exitRegistration;
        std::vector<Worker> workers;
        std::mutex workersMutex;
        std::vector<SOCKET> activeSockets;
        std::thread loginAccept, worldAccept;
        SOCKET loginListener = INVALID_SOCKET, worldListener = INVALID_SOCKET;
        std::uint16_t loginPort = 0, worldPort = 0, worldRemotePort = 0;
        std::string loginHostName, worldHostName;
        IdentityFrame identity;
        std::atomic<bool> stopping{false};
        bool started = false, wsaStarted = false;
    };

    RelayState& GetRelayState()
    {
        static RelayState* state = new RelayState();
        return *state;
    }
}

namespace EpochRelay
{
    RouteResult PrepareLogin(const char* address, std::uint16_t& localLoginPort)
    {
        localLoginPort = 0;
        std::string host;
        std::uint16_t port = 0;
        if (!ParseEndpoint(address, host, port, 3724)) return RouteResult::NotEpoch;
        if (port != 3724) return RouteResult::NotEpoch;
        if (_stricmp(host.c_str(), kEpochLoginHost) != 0 && host != kEpochLoopbackAlias)
            return RouteResult::NotEpoch;
        if (host == kEpochLoopbackAlias) host = kEpochLoginHost;
        try
        {
            return GetRelayState().Start(host, localLoginPort) ? RouteResult::Routed : RouteResult::Failed;
        }
        catch (...)
        {
            Log("Exception while starting the Epoch TCP relay.");
            return RouteResult::Failed;
        }
    }

    WorldRouteResult GetWorldListenerPort(std::uint32_t address, std::uint16_t remotePort,
        std::uint16_t& localWorldPort)
    {
        localWorldPort = 0;
        if (remotePort == 0) return WorldRouteResult::Failed;
        RelayState& relay = GetRelayState();
        if (!relay.IsStarted()) return WorldRouteResult::NotActive;
        return relay.SetWorldEndpoint(address, remotePort, localWorldPort)
            ? WorldRouteResult::Routed : WorldRouteResult::Failed;
    }

    WorldRouteResult GetWorldListenerPort(const char* host, std::uint16_t port, std::uint16_t& localPort)
    {
        localPort = 0;
        if (!GetRelayState().IsStarted()) return WorldRouteResult::NotActive;
        if (!host || !*host || !port) return WorldRouteResult::Failed;
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* result = nullptr;
        if (getaddrinfo(host, nullptr, &hints, &result) != 0 || !result)
            return WorldRouteResult::Failed;
        const auto address = reinterpret_cast<const sockaddr_in*>(result->ai_addr)->sin_addr.s_addr;
        freeaddrinfo(result);
        return GetWorldListenerPort(address, port, localPort);
    }

    void Shutdown() noexcept { GetRelayState().Stop(); }
}

#endif // WOWDECOMP_ARCH_64

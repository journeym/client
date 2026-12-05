#if defined(WOWDECOMP_ARCH_64)

#include "WoW/Source/WowServices/Win64/Epoch/EpochLoginRelay.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <winreg.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstddef>
#include <climits>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>
#include <condition_variable>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace
{
    constexpr char kEpochHost[] = "game.project-epoch.org";
    constexpr char kEpochLoopbackAlias[] = "127.0.0.2";
    constexpr std::uint16_t kEpochLoginPort = 3724;
    constexpr wchar_t kRelayHost[] = L"game.project-epoch.org";
    constexpr wchar_t kUserAgent[] = L"EpochTunnelTestLauncher/0.1 (+https://project-epoch.org)";
    constexpr DWORD kBearerFileOffset = 0x1C4A0;
    constexpr DWORD kBearerMarkerOffset = 0x1C4E4;
    constexpr LONGLONG kExpectedEpochDllSize = 179200;
    constexpr DWORD kSmbiosProvider = 0x52534D42; // 'RSMB'
    constexpr DWORD kIoBufferSize = 16 * 1024;
    constexpr DWORD kMaxRelayWorkers = 8;
    constexpr DWORD kIdentityExtensionSize = 37;
    constexpr DWORD kMaxLogonPacketSize = 0x423;

    void Log(const char* message, DWORD code = 0) noexcept
    {
        char buffer[512]{};
        if (code)
            sprintf_s(buffer, "[EpochRelay] %s (error %lu)\n", message, code);
        else
            sprintf_s(buffer, "[EpochRelay] %s\n", message);
        OutputDebugStringA(buffer);
    }

    void SecureClear(std::string& value) noexcept
    {
        if (!value.empty())
            SecureZeroMemory(&value[0], value.size());
        value.clear();
    }

    void SecureClear(std::wstring& value) noexcept
    {
        if (!value.empty())
            SecureZeroMemory(&value[0], value.size() * sizeof(wchar_t));
        value.clear();
    }

    enum class AddressParseResult
    {
        NotEpoch,
        ValidEpoch,
        InvalidEpoch
    };

    bool EqualsAsciiInsensitive(const std::string& lhs, const char* rhs) noexcept
    {
        const size_t rhsLength = std::strlen(rhs);
        if (lhs.size() != rhsLength)
            return false;

        for (size_t i = 0; i < rhsLength; ++i)
        {
            const unsigned char a = static_cast<unsigned char>(lhs[i]);
            const unsigned char b = static_cast<unsigned char>(rhs[i]);
            if (std::tolower(a) != std::tolower(b))
                return false;
        }
        return true;
    }

    AddressParseResult ParseEpochAddress(const char* address) noexcept
    {
        if (!address || !*address)
            return AddressParseResult::NotEpoch;

        std::string value(address);
        const size_t colon = value.rfind(':');
        std::string host = value;
        std::uint16_t port = kEpochLoginPort;

        if (colon != std::string::npos)
        {
            host = value.substr(0, colon);
            const std::string portText = value.substr(colon + 1);
            if (!EqualsAsciiInsensitive(host, kEpochHost) && host != kEpochLoopbackAlias)
                return AddressParseResult::NotEpoch;
            if (portText.empty())
                return AddressParseResult::InvalidEpoch;

            char* end = nullptr;
            const unsigned long parsed = std::strtoul(portText.c_str(), &end, 10);
            if (!end || *end != '\0' || parsed == 0 || parsed > 65535)
                return AddressParseResult::InvalidEpoch;
            port = static_cast<std::uint16_t>(parsed);
        }
        else if (!EqualsAsciiInsensitive(host, kEpochHost) && host != kEpochLoopbackAlias)
        {
            return AddressParseResult::NotEpoch;
        }

        return port == kEpochLoginPort ? AddressParseResult::ValidEpoch : AddressParseResult::InvalidEpoch;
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

    bool ResolveOriginalDllPath(std::wstring& path)
    {
        path.clear();

        // An explicit override is useful for diagnostic or non-standard layouts.
        // The normal case is resolved relative to WowClient64.exe below, so the
        // patch does not depend on the process current working directory.
        const DWORD overrideLength = GetEnvironmentVariableW(
            L"EPOCH_CONNECTION_DLL", nullptr, 0);
        if (overrideLength != 0)
        {
            std::vector<wchar_t> overridePath(overrideLength, L'\0');
            const DWORD copied = GetEnvironmentVariableW(
                L"EPOCH_CONNECTION_DLL",
                overridePath.data(),
                static_cast<DWORD>(overridePath.size()));
            if (copied == 0 || copied >= overridePath.size())
            {
                SecureZeroMemory(overridePath.data(), overridePath.size() * sizeof(wchar_t));
                Log("EPOCH_CONNECTION_DLL is set but its path could not be read.", GetLastError());
                return false;
            }

            path.assign(overridePath.data(), copied);
            SecureZeroMemory(overridePath.data(), overridePath.size() * sizeof(wchar_t));
            return !path.empty();
        }

        // GetModuleFileNameW(nullptr, ...) returns the path of the running EXE,
        // not the current directory and not the path of WarcraftXL.dll.
        std::vector<wchar_t> modulePath(512, L'\0');
        DWORD length = 0;
        for (;;)
        {
            SetLastError(ERROR_SUCCESS);
            length = GetModuleFileNameW(
                nullptr,
                modulePath.data(),
                static_cast<DWORD>(modulePath.size()));

            if (length == 0)
            {
                Log("Could not determine the WowClient64.exe path.", GetLastError());
                SecureZeroMemory(modulePath.data(), modulePath.size() * sizeof(wchar_t));
                return false;
            }

            // A return equal to the buffer size indicates truncation on supported
            // Windows versions. Grow up to the maximum Win32 path capacity.
            if (length < modulePath.size())
                break;

            if (modulePath.size() >= 32768)
            {
                Log("WowClient64.exe path exceeds the supported path buffer.");
                SecureZeroMemory(modulePath.data(), modulePath.size() * sizeof(wchar_t));
                return false;
            }

            const size_t nextSize = (std::min)(modulePath.size() * 2, size_t{32768});
            modulePath.resize(nextSize, L'\0');
        }

        std::wstring executablePath(modulePath.data(), length);
        SecureZeroMemory(modulePath.data(), modulePath.size() * sizeof(wchar_t));

        const size_t separator = executablePath.find_last_of(L"\\/");
        if (separator == std::wstring::npos)
        {
            Log("Could not determine the Epoch client directory from WowClient64.exe.");
            SecureClear(executablePath);
            return false;
        }

        executablePath.resize(separator + 1);
        executablePath += L"EpochConnection.dll";
        path = std::move(executablePath);
        return true;
    }

    bool LoadBearerFromOriginalDll(std::string& bearer)
    {
        bearer.clear();
        std::wstring path;
        if (!ResolveOriginalDllPath(path))
            return false;

        HANDLE file = CreateFileW(
            path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        const DWORD openError = (file == INVALID_HANDLE_VALUE) ? GetLastError() : ERROR_SUCCESS;
        SecureClear(path);
        if (file == INVALID_HANDLE_VALUE)
        {
            Log("Could not open EpochConnection.dll beside WowClient64.exe (or at EPOCH_CONNECTION_DLL).",
                openError);
            return false;
        }

        LARGE_INTEGER size{};
        bool ok = GetFileSizeEx(file, &size) && size.QuadPart == kExpectedEpochDllSize;
        std::array<char, 64> credential{};
        std::array<char, 4> marker{};

        LARGE_INTEGER position{};
        position.QuadPart = kBearerFileOffset;
        if (ok)
            ok = SetFilePointerEx(file, position, nullptr, FILE_BEGIN) != FALSE;
        DWORD read = 0;
        if (ok)
            ok = ReadFile(file, credential.data(), static_cast<DWORD>(credential.size()), &read, nullptr) && read == credential.size();

        position.QuadPart = kBearerMarkerOffset;
        if (ok)
            ok = SetFilePointerEx(file, position, nullptr, FILE_BEGIN) != FALSE;
        read = 0;
        if (ok)
            ok = ReadFile(file, marker.data(), static_cast<DWORD>(marker.size()), &read, nullptr) && read == marker.size();

        CloseHandle(file);

        ok = ok && std::memcmp(marker.data(), "EHW1", 4) == 0;
        for (unsigned char ch : credential)
        {
            const bool valid = (ch >= '0' && ch <= '9') ||
                (ch >= 'A' && ch <= 'Z') ||
                (ch >= 'a' && ch <= 'z') || ch == '-' || ch == '_';
            ok = ok && valid;
        }

        if (ok)
            bearer.assign(credential.data(), credential.size());
        SecureZeroMemory(credential.data(), credential.size());
        SecureZeroMemory(marker.data(), marker.size());

        if (!ok)
            Log("EpochConnection.dll does not match the expected embedded credential layout.");
        return ok;
    }

    SOCKET CreateLoopbackListener(std::uint16_t& port)
    {
        port = 0;
        SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener == INVALID_SOCKET)
            return INVALID_SOCKET;

        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;

        if (bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR ||
            listen(listener, SOMAXCONN) == SOCKET_ERROR)
        {
            const int error = WSAGetLastError();
            closesocket(listener);
            WSASetLastError(error);
            return INVALID_SOCKET;
        }

        int addressLength = sizeof(address);
        if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &addressLength) == SOCKET_ERROR)
        {
            const int error = WSAGetLastError();
            closesocket(listener);
            WSASetLastError(error);
            return INVALID_SOCKET;
        }

        u_long nonBlocking = 1;
        if (ioctlsocket(listener, FIONBIO, &nonBlocking) == SOCKET_ERROR)
        {
            const int error = WSAGetLastError();
            closesocket(listener);
            WSASetLastError(error);
            return INVALID_SOCKET;
        }

        port = ntohs(address.sin_port);
        return listener;
    }

    bool SendAll(SOCKET socketHandle, const std::uint8_t* data, size_t length)
    {
        size_t sentTotal = 0;
        while (sentTotal < length)
        {
            const int chunk = static_cast<int>(std::min<size_t>(length - sentTotal, INT_MAX));
            const int sent = send(
                socketHandle,
                reinterpret_cast<const char*>(data + sentTotal),
                chunk,
                0);
            if (sent == SOCKET_ERROR)
            {
                const int error = WSAGetLastError();
                if (error == WSAEINTR)
                    continue;
                return false;
            }
            if (sent == 0)
                return false;
            sentTotal += static_cast<size_t>(sent);
        }
        return true;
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

    class LoginPacketInjector
    {
    public:
        explicit LoginPacketInjector(const IdentityFrame& identity)
            : m_identity(identity)
        {
        }

        bool Process(const std::uint8_t* input, size_t inputLength, std::vector<std::uint8_t>& output)
        {
            output.clear();
            if (!inputLength)
                return true;

            if (m_done)
            {
                output.assign(input, input + inputLength);
                return true;
            }

            if (m_pending.empty() && input[0] != 0x00 && input[0] != 0x02)
            {
                m_done = true;
                output.assign(input, input + inputLength);
                return true;
            }

            m_pending.insert(m_pending.end(), input, input + inputLength);
            if (m_pending.size() < 4)
                return true;

            if (m_pending[0] != 0x00 && m_pending[0] != 0x02)
            {
                FlushUnmodified(output);
                return true;
            }

            const std::uint16_t bodyLength = static_cast<std::uint16_t>(m_pending[2]) |
                (static_cast<std::uint16_t>(m_pending[3]) << 8);
            const size_t packetLength = static_cast<size_t>(bodyLength) + 4;
            if (packetLength < 0x22 || packetLength > kMaxLogonPacketSize)
            {
                FlushUnmodified(output);
                return true;
            }

            if (m_pending.size() < packetLength)
                return true;

            const std::uint8_t challengeLength = m_pending[0x21];
            if (packetLength < static_cast<size_t>(0x22) + challengeLength)
            {
                FlushUnmodified(output);
                return true;
            }

            const bool hasExistingExtension = HasValidExistingExtension(packetLength);
            if (!hasExistingExtension && bodyLength <= 0xFFFFu - kIdentityExtensionSize)
            {
                const std::uint16_t adjustedLength = static_cast<std::uint16_t>(bodyLength + kIdentityExtensionSize);
                m_pending[2] = static_cast<std::uint8_t>(adjustedLength & 0xFF);
                m_pending[3] = static_cast<std::uint8_t>((adjustedLength >> 8) & 0xFF);
                m_pending.insert(
                    m_pending.begin() + static_cast<std::ptrdiff_t>(packetLength),
                    m_identity.bytes.begin(),
                    m_identity.bytes.end());
            }

            output.swap(m_pending);
            m_done = true;
            return true;
        }

        void Flush(std::vector<std::uint8_t>& output)
        {
            if (!m_pending.empty())
                output.swap(m_pending);
            m_done = true;
        }

    private:
        bool HasValidExistingExtension(size_t packetLength) const noexcept
        {
            if (packetLength < kIdentityExtensionSize)
                return false;
            const size_t offset = packetLength - kIdentityExtensionSize;
            if (m_pending[offset] != 'E' || m_pending[offset + 1] != 'H' ||
                m_pending[offset + 2] != 'W' || m_pending[offset + 3] != '1')
                return false;
            if (m_pending[offset + 4] != 1 && m_pending[offset + 4] != 2)
                return false;

            std::uint8_t aggregate = 0;
            for (size_t i = 5; i < kIdentityExtensionSize; ++i)
                aggregate |= m_pending[offset + i];
            return aggregate != 0;
        }

        void FlushUnmodified(std::vector<std::uint8_t>& output)
        {
            output.swap(m_pending);
            m_done = true;
        }

        const IdentityFrame& m_identity;
        std::vector<std::uint8_t> m_pending;
        bool m_done = false;
    };

    struct AsyncCompletion
    {
        std::mutex mutex;
        std::condition_variable changed;
        bool ready = false;
        DWORD error = ERROR_SUCCESS;
        DWORD bytes = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE bufferType = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;

        void Reset()
        {
            std::lock_guard<std::mutex> guard(mutex);
            ready = false;
            error = ERROR_SUCCESS;
            bytes = 0;
            bufferType = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
        }

        void Complete(DWORD resultError, DWORD transferred = 0,
            WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE)
        {
            {
                std::lock_guard<std::mutex> guard(mutex);
                if (ready)
                    return;
                ready = true;
                error = resultError;
                bytes = transferred;
                bufferType = type;
            }
            changed.notify_all();
        }

        bool Wait(DWORD& resultError, DWORD& transferred, WINHTTP_WEB_SOCKET_BUFFER_TYPE& type)
        {
            std::unique_lock<std::mutex> lock(mutex);
            changed.wait(lock, [this]() { return ready; });
            resultError = error;
            transferred = bytes;
            type = bufferType;
            return resultError == ERROR_SUCCESS;
        }
    };

    class Tunnel;

    struct CallbackContextRegistry
    {
        std::mutex mutex;
        std::unordered_map<DWORD_PTR, std::shared_ptr<Tunnel>> contexts;
    };

    CallbackContextRegistry& GetCallbackContextRegistry()
    {
        // Intentionally process-lifetime: WinHTTP can deliver HANDLE_CLOSING
        // after Shutdown() returns, so this registry must outlive static teardown.
        static CallbackContextRegistry* registry = new CallbackContextRegistry();
        return *registry;
    }

    class Tunnel : public std::enable_shared_from_this<Tunnel>
    {
    public:
        Tunnel(SOCKET localSocket, bool login, const std::string& bearer,
            const IdentityFrame& identity, std::uint16_t worldPort)
            : m_localSocket(localSocket),
              m_login(login),
              m_bearer(bearer),
              m_identity(identity),
              m_worldPort(worldPort),
              m_loginInjector(identity)
        {
            m_webSocketReceiveBuffer.resize(kIoBufferSize);
        }

        ~Tunnel()
        {
            SecureClear(m_bearer);
            CloseLocalSocket();
        }

        void Run() noexcept
        {
            std::thread localToWebSocket;
            std::thread webSocketToLocal;
            try
            {
                RegisterCallbackContext();
                if (!OpenWebSocket() || m_stopping.load())
                {
                    RequestStop();
                    CloseAllWinHttpHandles();
                    CloseLocalSocket();
                    return;
                }

                try
                {
                    localToWebSocket = std::thread([this]() { PumpLocalToWebSocket(); });
                    webSocketToLocal = std::thread([this]() { PumpWebSocketToLocal(); });
                }
                catch (...)
                {
                    Log("Could not start both tunnel pump workers.");
                    RequestStop();
                }

                if (localToWebSocket.joinable())
                    localToWebSocket.join();
                if (webSocketToLocal.joinable())
                    webSocketToLocal.join();

                RequestStop();
                CloseAllWinHttpHandles();
                CloseLocalSocket();
            }
            catch (...)
            {
                Log("Unexpected exception in an Epoch relay worker.");
                RequestStop();
                if (localToWebSocket.joinable())
                {
                    try { localToWebSocket.join(); } catch (...) { }
                }
                if (webSocketToLocal.joinable())
                {
                    try { webSocketToLocal.join(); } catch (...) { }
                }
                CloseAllWinHttpHandles();
                CloseLocalSocket();
            }
        }

        void RequestStop() noexcept
        {
            bool expected = false;
            if (!m_stopping.compare_exchange_strong(expected, true))
                return;

            const SOCKET local = m_localSocket.load();
            if (local != INVALID_SOCKET)
                shutdown(local, SD_BOTH);

            CloseWebSocketForCancellation();
            CloseRequestForCancellation();
            m_httpCompletion.Complete(ERROR_OPERATION_ABORTED);
            m_sendCompletion.Complete(ERROR_OPERATION_ABORTED);
            m_receiveCompletion.Complete(ERROR_OPERATION_ABORTED);
        }

    private:
        static void CALLBACK StatusCallback(
            HINTERNET internet,
            DWORD_PTR context,
            DWORD status,
            LPVOID statusInformation,
            DWORD statusInformationLength) noexcept
        {
            try
            {
                std::shared_ptr<Tunnel> tunnel;
                {
                    auto& registry = GetCallbackContextRegistry();
                    std::lock_guard<std::mutex> guard(registry.mutex);
                    const auto found = registry.contexts.find(context);
                    if (found == registry.contexts.end())
                        return;
                    tunnel = found->second;
                }
                tunnel->OnStatus(internet, status, statusInformation, statusInformationLength);
            }
            catch (...)
            {
                // Exceptions must never unwind through the WinHTTP callback ABI.
                OutputDebugStringA("[EpochRelay] Exception in WinHTTP status callback\n");
            }
        }

        void RegisterCallbackContext()
        {
            const DWORD_PTR context = reinterpret_cast<DWORD_PTR>(this);
            auto& registry = GetCallbackContextRegistry();
            std::lock_guard<std::mutex> guard(registry.mutex);
            registry.contexts[context] = shared_from_this();
            m_contextRegistered.store(true);
        }

        bool AttachHandle(HINTERNET handle, std::atomic<HINTERNET>* callbackHandle = nullptr)
        {
            if (!handle)
                return false;

            DWORD_PTR context = reinterpret_cast<DWORD_PTR>(this);
            if (!WinHttpSetOption(
                    handle,
                    WINHTTP_OPTION_CONTEXT_VALUE,
                    &context,
                    sizeof(context)))
                return false;

            const WINHTTP_STATUS_CALLBACK previous = WinHttpSetStatusCallback(
                handle,
                &Tunnel::StatusCallback,
                WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,
                0);
            if (previous == WINHTTP_INVALID_STATUS_CALLBACK)
                return false;

            // The caller cannot close this not-yet-published handle until this
            // function returns. Count it only after HANDLE_CLOSING can be received.
            {
                std::lock_guard<std::mutex> guard(m_handleCountMutex);
                ++m_registeredHandles;
            }
            if (callbackHandle)
                callbackHandle->store(handle);
            return true;
        }

        void OnStatus(HINTERNET internet, DWORD status, LPVOID statusInformation, DWORD statusInformationLength)
        {
            switch (status)
            {
            case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
            case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
                m_httpCompletion.Complete(ERROR_SUCCESS);
                break;

            case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: // WinHttpWebSocketReceive completion
                if (statusInformation && statusInformationLength >= sizeof(WINHTTP_WEB_SOCKET_STATUS))
                {
                    const auto* state = static_cast<const WINHTTP_WEB_SOCKET_STATUS*>(statusInformation);
                    m_receiveCompletion.Complete(
                        ERROR_SUCCESS,
                        state->dwBytesTransferred,
                        state->eBufferType);
                }
                else
                {
                    m_receiveCompletion.Complete(ERROR_INVALID_DATA);
                }
                break;

            case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE: // WinHttpWebSocketSend completion
                if (statusInformation && statusInformationLength >= sizeof(WINHTTP_WEB_SOCKET_STATUS))
                {
                    const auto* state = static_cast<const WINHTTP_WEB_SOCKET_STATUS*>(statusInformation);
                    m_sendCompletion.Complete(ERROR_SUCCESS, state->dwBytesTransferred, state->eBufferType);
                }
                else
                {
                    m_sendCompletion.Complete(ERROR_SUCCESS);
                }
                break;

            case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
                if (statusInformation)
                {
                    if (internet == m_webSocketCallbackHandle.load())
                    {
                        const auto* result = static_cast<const WINHTTP_WEB_SOCKET_ASYNC_RESULT*>(statusInformation);
                        const DWORD error = result->AsyncResult.dwError ? result->AsyncResult.dwError : ERROR_GEN_FAILURE;
                        if (result->Operation == WINHTTP_WEB_SOCKET_SEND_OPERATION)
                            m_sendCompletion.Complete(error);
                        else
                            m_receiveCompletion.Complete(error);
                    }
                    else
                    {
                        const auto* result = static_cast<const WINHTTP_ASYNC_RESULT*>(statusInformation);
                        m_httpCompletion.Complete(result->dwError ? result->dwError : ERROR_GEN_FAILURE);
                    }
                }
                else
                {
                    m_httpCompletion.Complete(ERROR_GEN_FAILURE);
                }
                break;

            case WINHTTP_CALLBACK_STATUS_SECURE_FAILURE:
                m_httpCompletion.Complete(ERROR_WINHTTP_SECURE_FAILURE);
                break;

            case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
                if (internet == m_webSocketCallbackHandle.load())
                {
                    m_sendCompletion.Complete(ERROR_OPERATION_ABORTED);
                    m_receiveCompletion.Complete(ERROR_OPERATION_ABORTED);
                }
                if (internet == m_requestCallbackHandle.load())
                    m_httpCompletion.Complete(ERROR_OPERATION_ABORTED);
                {
                    std::lock_guard<std::mutex> guard(m_handleCountMutex);
                    ++m_closedHandles;
                }
                MaybeReleaseCallbackContext();
                break;

            default:
                break;
            }
        }

        void MaybeReleaseCallbackContext()
        {
            bool shouldRelease = false;
            {
                std::lock_guard<std::mutex> guard(m_handleCountMutex);
                shouldRelease = m_closeSequenceStarted &&
                    m_closedHandles >= m_registeredHandles;
            }
            if (!shouldRelease || !m_contextRegistered.exchange(false))
                return;

            const DWORD_PTR context = reinterpret_cast<DWORD_PTR>(this);
            auto& registry = GetCallbackContextRegistry();
            std::lock_guard<std::mutex> guard(registry.mutex);
            const auto found = registry.contexts.find(context);
            if (found != registry.contexts.end() && found->second.get() == this)
                registry.contexts.erase(found);
        }

        HINTERNET GetWebSocketHandle() const
        {
            std::lock_guard<std::mutex> guard(m_handlesMutex);
            return m_webSocket;
        }

        bool OpenWebSocket()
        {
            HINTERNET session = WinHttpOpen(
                kUserAgent,
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                WINHTTP_NO_PROXY_NAME,
                WINHTTP_NO_PROXY_BYPASS,
                WINHTTP_FLAG_ASYNC);
            if (!session)
            {
                Log("WinHttpOpen failed.", GetLastError());
                return false;
            }
            if (!AttachHandle(session))
            {
                WinHttpCloseHandle(session);
                Log("Could not register the WinHTTP session callback.");
                return false;
            }
            {
                std::lock_guard<std::mutex> guard(m_handlesMutex);
                m_session = session;
            }

            if (!WinHttpSetTimeouts(session, 10000, 10000, 15000, 15000))
            {
                Log("WinHttpSetTimeouts failed.", GetLastError());
                return false;
            }

            HINTERNET connection = WinHttpConnect(
                session,
                kRelayHost,
                INTERNET_DEFAULT_HTTPS_PORT,
                0);
            if (!connection)
            {
                Log("WinHttpConnect failed.", GetLastError());
                return false;
            }
            if (!AttachHandle(connection))
            {
                WinHttpCloseHandle(connection);
                Log("Could not register the WinHTTP connection callback.");
                return false;
            }
            {
                std::lock_guard<std::mutex> guard(m_handlesMutex);
                m_connection = connection;
            }

            const std::wstring path = m_login
                ? L"/relay/auth?worldPort=" + std::to_wstring(m_worldPort)
                : L"/relay/world";
            HINTERNET request = WinHttpOpenRequest(
                connection,
                L"GET",
                path.c_str(),
                nullptr,
                WINHTTP_NO_REFERER,
                WINHTTP_DEFAULT_ACCEPT_TYPES,
                WINHTTP_FLAG_SECURE);
            if (!request)
            {
                Log("WinHttpOpenRequest failed.", GetLastError());
                return false;
            }
            if (!AttachHandle(request, &m_requestCallbackHandle))
            {
                WinHttpCloseHandle(request);
                Log("Could not register the WinHTTP request callback.");
                return false;
            }
            {
                std::lock_guard<std::mutex> guard(m_handlesMutex);
                m_request = request;
            }

            DWORD disabledFeatures = 7; // cookies | redirects | automatic authentication
            BOOL optionsSet = FALSE;
            DWORD optionError = ERROR_SUCCESS;
            {
                std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
                if (!m_stopping.load())
                {
                    optionsSet = WinHttpSetOption(
                        request,
                        WINHTTP_OPTION_DISABLE_FEATURE,
                        &disabledFeatures,
                        sizeof(disabledFeatures));
                    if (optionsSet)
                        optionsSet = WinHttpSetOption(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0);
                    if (!optionsSet)
                        optionError = GetLastError();
                }
            }
            if (!optionsSet)
            {
                Log("Could not configure WinHTTP request features or WebSocket upgrade.", optionError);
                return false;
            }

            std::wstring authorization = L"Authorization: Bearer ";
            authorization.reserve(authorization.size() + m_bearer.size() + 2);
            for (unsigned char ch : m_bearer)
                authorization.push_back(static_cast<wchar_t>(ch));
            authorization.append(L"\r\n");

            BOOL headerAdded = FALSE;
            {
                std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
                if (!m_stopping.load())
                {
                    headerAdded = WinHttpAddRequestHeaders(
                        request,
                        authorization.c_str(),
                        static_cast<DWORD>(authorization.size()),
                        WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
                }
            }
            SecureClear(authorization);
            // WinHttpAddRequestHeaders copies the header into the request.
            // This per-connection credential copy is no longer needed.
            SecureClear(m_bearer);
            if (!headerAdded)
            {
                Log("Adding relay Authorization header failed.", GetLastError());
                return false;
            }

            m_httpCompletion.Reset();
            BOOL sent = FALSE;
            {
                std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
                if (!m_stopping.load())
                {
                    sent = WinHttpSendRequest(
                        request,
                        WINHTTP_NO_ADDITIONAL_HEADERS,
                        0,
                        WINHTTP_NO_REQUEST_DATA,
                        0,
                        0,
                        reinterpret_cast<DWORD_PTR>(this));
                }
            }
            if (!sent)
            {
                Log("WinHttpSendRequest failed.", GetLastError());
                return false;
            }

            DWORD operationError = ERROR_SUCCESS;
            DWORD ignoredBytes = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE ignoredType = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
            if (!m_httpCompletion.Wait(operationError, ignoredBytes, ignoredType))
            {
                Log("WinHTTP request send did not complete.", operationError);
                return false;
            }

            m_httpCompletion.Reset();
            BOOL responseStarted = FALSE;
            {
                std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
                if (!m_stopping.load())
                    responseStarted = WinHttpReceiveResponse(request, nullptr);
            }
            if (!responseStarted)
            {
                Log("WinHttpReceiveResponse failed.", GetLastError());
                return false;
            }
            if (!m_httpCompletion.Wait(operationError, ignoredBytes, ignoredType))
            {
                Log("WinHTTP response headers did not arrive.", operationError);
                return false;
            }

            DWORD statusCode = 0;
            DWORD statusCodeSize = sizeof(statusCode);
            BOOL statusRead = FALSE;
            {
                std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
                if (!m_stopping.load())
                {
                    statusRead = WinHttpQueryHeaders(
                        request,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX,
                        &statusCode,
                        &statusCodeSize,
                        WINHTTP_NO_HEADER_INDEX);
                }
            }
            if (!statusRead || statusCode != 101)
            {
                Log("Relay refused the WebSocket upgrade (expected HTTP 101).", statusRead ? statusCode : GetLastError());
                return false;
            }

            HINTERNET webSocket = nullptr;
            {
                std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
                if (!m_stopping.load())
                    webSocket = WinHttpWebSocketCompleteUpgrade(request, reinterpret_cast<DWORD_PTR>(this));
            }
            if (!webSocket)
            {
                Log("WinHttpWebSocketCompleteUpgrade failed.", GetLastError());
                return false;
            }
            if (!AttachHandle(webSocket, &m_webSocketCallbackHandle))
            {
                WinHttpCloseHandle(webSocket);
                Log("Could not register the WebSocket callback.");
                return false;
            }
            {
                std::lock_guard<std::mutex> guard(m_handlesMutex);
                m_webSocket = webSocket;
            }

            DWORD keepAliveMs = 20000;
            BOOL keepAliveSet = FALSE;
            DWORD keepAliveError = ERROR_SUCCESS;
            {
                std::scoped_lock apiGuard(m_webSocketSendApiMutex, m_webSocketReceiveApiMutex);
                if (!m_stopping.load())
                {
                    keepAliveSet = WinHttpSetOption(
                        webSocket,
                        WINHTTP_OPTION_WEB_SOCKET_KEEPALIVE_INTERVAL,
                        &keepAliveMs,
                        sizeof(keepAliveMs));
                    if (!keepAliveSet)
                        keepAliveError = GetLastError();
                }
            }
            if (!keepAliveSet)
            {
                Log("Could not set the WebSocket keepalive interval.", keepAliveError);
                return false;
            }

            // The upgraded socket owns the connection now; close the HTTP request handle.
            CloseRequestAfterUpgrade();
            return !m_stopping.load();
        }

        void CloseRequestAfterUpgrade()
        {
            std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
            CloseHandleMember(m_request);
        }

        void CloseHandleMember(HINTERNET& member)
        {
            HINTERNET handle = nullptr;
            {
                std::lock_guard<std::mutex> guard(m_handlesMutex);
                handle = member;
                member = nullptr;
            }
            if (handle)
                WinHttpCloseHandle(handle);
        }

        void CloseWebSocketForCancellation() noexcept
        {
            std::scoped_lock apiGuard(m_webSocketSendApiMutex, m_webSocketReceiveApiMutex);
            CloseHandleMember(m_webSocket);
        }

        void CloseRequestForCancellation() noexcept
        {
            std::lock_guard<std::mutex> apiGuard(m_requestApiMutex);
            CloseHandleMember(m_request);
        }

        void CloseAllWinHttpHandles()
        {
            // Pumps have stopped before this is called. Close children before parents.
            CloseWebSocketForCancellation();
            CloseRequestForCancellation();
            CloseHandleMember(m_connection);
            CloseHandleMember(m_session);
            {
                std::lock_guard<std::mutex> guard(m_handleCountMutex);
                m_closeSequenceStarted = true;
            }
            MaybeReleaseCallbackContext();
        }

        bool WaitForCompletion(AsyncCompletion& completion, DWORD& error,
            DWORD& transferred, WINHTTP_WEB_SOCKET_BUFFER_TYPE& type)
        {
            return completion.Wait(error, transferred, type);
        }

        bool SendWebSocket(const std::uint8_t* data, size_t length)
        {
            if (!length || length > MAXDWORD || m_stopping.load())
                return length == 0 && !m_stopping.load();

            // The member buffer remains alive until the asynchronous completion or
            // HANDLE_CLOSING callback, even when shutdown cancels the send.
            m_webSocketSendBuffer.assign(data, data + length);
            m_sendCompletion.Reset();

            DWORD result = ERROR_INVALID_HANDLE;
            {
                std::lock_guard<std::mutex> apiGuard(m_webSocketSendApiMutex);
                if (!m_stopping.load())
                {
                    HINTERNET socket = GetWebSocketHandle();
                    if (socket)
                    {
                        result = WinHttpWebSocketSend(
                            socket,
                            WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
                            m_webSocketSendBuffer.data(),
                            static_cast<DWORD>(m_webSocketSendBuffer.size()));
                    }
                }
            }

            if (result == NO_ERROR)
                return true;
            if (result != ERROR_IO_PENDING)
            {
                if (!m_stopping.load())
                    Log("WinHttpWebSocketSend failed.", result);
                return false;
            }

            DWORD operationError = ERROR_SUCCESS;
            DWORD transferred = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
            const bool ok = WaitForCompletion(m_sendCompletion, operationError, transferred, type);
            return ok;
        }

        bool ReceiveWebSocket(DWORD& transferred, WINHTTP_WEB_SOCKET_BUFFER_TYPE& type)
        {
            if (m_stopping.load())
                return false;
            m_receiveCompletion.Reset();

            DWORD immediateBytes = 0;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE immediateType = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
            DWORD result = ERROR_INVALID_HANDLE;
            {
                std::lock_guard<std::mutex> apiGuard(m_webSocketReceiveApiMutex);
                if (!m_stopping.load())
                {
                    HINTERNET socket = GetWebSocketHandle();
                    if (socket)
                    {
                        result = WinHttpWebSocketReceive(
                            socket,
                            m_webSocketReceiveBuffer.data(),
                            static_cast<DWORD>(m_webSocketReceiveBuffer.size()),
                            &immediateBytes,
                            &immediateType);
                    }
                }
            }

            // The session was opened with WINHTTP_FLAG_ASYNC. For an async
            // WebSocket handle, completion data is delivered through
            // WINHTTP_CALLBACK_STATUS_READ_COMPLETE, including when WinHTTP
            // can complete the operation without queuing network I/O. The
            // direct output parameters are only documented for synchronous
            // handles, so always consume the callback result here.
            if (result != NO_ERROR && result != ERROR_IO_PENDING)
            {
                if (!m_stopping.load())
                    Log("WinHttpWebSocketReceive failed.", result);
                return false;
            }

            DWORD operationError = ERROR_SUCCESS;
            WINHTTP_WEB_SOCKET_BUFFER_TYPE completedType = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
            if (!WaitForCompletion(m_receiveCompletion, operationError, transferred, completedType))
                return false;
            type = completedType;
            return true;
        }

        void PumpLocalToWebSocket() noexcept
        {
            try
            {
                std::vector<std::uint8_t> localBuffer(kIoBufferSize);
                std::vector<std::uint8_t> outgoing;
                while (!m_stopping.load())
                {
                    const SOCKET local = m_localSocket.load();
                    if (local == INVALID_SOCKET)
                        break;

                    const int received = recv(
                        local,
                        reinterpret_cast<char*>(localBuffer.data()),
                        static_cast<int>(localBuffer.size()),
                        0);
                    if (received == 0)
                    {
                        if (m_login)
                        {
                            m_loginInjector.Flush(outgoing);
                            if (!outgoing.empty())
                                SendWebSocket(outgoing.data(), outgoing.size());
                        }
                        break;
                    }
                    if (received == SOCKET_ERROR)
                    {
                        const int error = WSAGetLastError();
                        if (error == WSAEINTR)
                            continue;
                        break;
                    }

                    outgoing.clear();
                    if (m_login)
                    {
                        if (!m_loginInjector.Process(localBuffer.data(), static_cast<size_t>(received), outgoing))
                            break;
                        if (outgoing.empty())
                            continue; // wait for the rest of a fragmented first Grunt packet
                    }
                    else
                    {
                        outgoing.assign(localBuffer.begin(), localBuffer.begin() + received);
                    }

                    if (!SendWebSocket(outgoing.data(), outgoing.size()))
                        break;
                }
            }
            catch (...)
            {
                Log("Unexpected exception in the local-to-WebSocket pump.");
            }
            RequestStop();
        }

        void PumpWebSocketToLocal() noexcept
        {
            try
            {
                while (!m_stopping.load())
                {
                    DWORD bytes = 0;
                    WINHTTP_WEB_SOCKET_BUFFER_TYPE type = WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;
                    if (!ReceiveWebSocket(bytes, type))
                        break;

                    if (type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE)
                        break;

                    if (bytes && !SendAll(
                            m_localSocket.load(),
                            m_webSocketReceiveBuffer.data(),
                            bytes))
                        break;
                }
            }
            catch (...)
            {
                Log("Unexpected exception in the WebSocket-to-local pump.");
            }
            RequestStop();
        }

        void CloseLocalSocket() noexcept
        {
            const SOCKET local = m_localSocket.exchange(INVALID_SOCKET);
            if (local != INVALID_SOCKET)
                closesocket(local);
        }

        std::atomic<SOCKET> m_localSocket{ INVALID_SOCKET };
        const bool m_login;
        std::string m_bearer;
        const IdentityFrame& m_identity;
        const std::uint16_t m_worldPort;
        LoginPacketInjector m_loginInjector;
        std::atomic<bool> m_stopping{ false };

        mutable std::mutex m_handlesMutex;
        HINTERNET m_session = nullptr;
        HINTERNET m_connection = nullptr;
        HINTERNET m_request = nullptr;
        HINTERNET m_webSocket = nullptr;

        std::mutex m_requestApiMutex;
        std::mutex m_webSocketSendApiMutex;
        std::mutex m_webSocketReceiveApiMutex;

        std::atomic<HINTERNET> m_requestCallbackHandle{ nullptr };
        std::atomic<HINTERNET> m_webSocketCallbackHandle{ nullptr };

        AsyncCompletion m_httpCompletion;
        AsyncCompletion m_sendCompletion;
        AsyncCompletion m_receiveCompletion;
        std::vector<std::uint8_t> m_webSocketSendBuffer;
        std::vector<std::uint8_t> m_webSocketReceiveBuffer;

        std::mutex m_handleCountMutex;
        DWORD m_registeredHandles = 0;
        DWORD m_closedHandles = 0;
        bool m_closeSequenceStarted = false;
        std::atomic<bool> m_contextRegistered{ false };
    };

    struct WorkerJob
    {
        std::shared_ptr<Tunnel> tunnel;
        std::thread thread;
        std::atomic<bool> finished{ false };
    };

    class RelayState
    {
    public:
        ~RelayState()
        {
            Stop();
            SecureClear(m_bearer);
            SecureZeroMemory(&m_identity, sizeof(m_identity));
        }

        bool Start(std::uint16_t& loginPort)
        {
            std::lock_guard<std::mutex> startGuard(m_startMutex);
            if (m_permanentlyStopped)
                return false;
            if (m_started)
            {
                if (m_stopping.load())
                    return false;
                loginPort = m_loginPort;
                return true;
            }
            // A previous startup attempt may have failed before listeners were
            // fully published; allow a clean retry while not permanently stopped.
            m_stopping.store(false);
            m_stopStarted = false;

            WSADATA winsock{};
            const int startup = WSAStartup(MAKEWORD(2, 2), &winsock);
            if (startup != 0)
            {
                Log("WSAStartup failed.", static_cast<DWORD>(startup));
                return false;
            }
            m_wsaStarted = true;

            if (!LoadBearerFromOriginalDll(m_bearer))
            {
                StopStartupResources();
                return false;
            }
            if (!m_identity.Initialize())
            {
                Log("Could not calculate the Epoch EHW1 machine identity.");
                SecureClear(m_bearer);
                StopStartupResources();
                return false;
            }

            m_loginListener = CreateLoopbackListener(m_loginPort);
            if (m_loginListener == INVALID_SOCKET)
            {
                Log("Could not create the local Epoch login listener.", WSAGetLastError());
                SecureClear(m_bearer);
                StopStartupResources();
                return false;
            }

            m_worldListener = CreateLoopbackListener(m_worldPort);
            if (m_worldListener == INVALID_SOCKET)
            {
                Log("Could not create the local Epoch world listener.", WSAGetLastError());
                SecureClear(m_bearer);
                StopStartupResources();
                return false;
            }

            m_stopping.store(false);
            try
            {
                m_loginAcceptThread = std::thread([this]() { AcceptLoop(m_loginListener, true); });
                m_worldAcceptThread = std::thread([this]() { AcceptLoop(m_worldListener, false); });
            }
            catch (...)
            {
                Log("Could not start both Epoch listener workers.");
                m_stopping.store(true);
                if (m_loginAcceptThread.joinable())
                    m_loginAcceptThread.join();
                if (m_worldAcceptThread.joinable())
                    m_worldAcceptThread.join();
                StopStartupResources();
                return false;
            }

            m_started = true;
            loginPort = m_loginPort;
            std::call_once(m_atexitRegistration, []() { std::atexit(&EpochRelay::Shutdown); });

            char message[160]{};
            sprintf_s(message, "Login and world listeners ready (login=%u, world=%u).", m_loginPort, m_worldPort);
            Log(message);
            return true;
        }

        EpochRelay::WorldRouteResult GetWorldPort(std::uint16_t& port)
        {
            std::lock_guard<std::mutex> guard(m_startMutex);
            port = 0;
            if (m_permanentlyStopped || m_stopping.load())
                return EpochRelay::WorldRouteResult::Failed;
            if (!m_started)
                return EpochRelay::WorldRouteResult::NotActive;
            if (m_worldListener == INVALID_SOCKET || m_worldPort == 0)
                return EpochRelay::WorldRouteResult::Failed;
            port = m_worldPort;
            return EpochRelay::WorldRouteResult::Routed;
        }

        void Stop() noexcept
        {
            {
                std::lock_guard<std::mutex> guard(m_startMutex);
                if (!m_started)
                {
                    if (m_wsaStarted)
                        StopStartupResources();
                    return;
                }
                if (m_stopStarted)
                    return;
                m_stopStarted = true;
                m_stopping.store(true);
                m_permanentlyStopped = true;
            }

            // Accept() is nonblocking; setting the stop flag lets both listener workers exit.
            if (m_loginAcceptThread.joinable())
                m_loginAcceptThread.join();
            if (m_worldAcceptThread.joinable())
                m_worldAcceptThread.join();

            CloseListener(m_loginListener);
            CloseListener(m_worldListener);

            std::vector<std::shared_ptr<WorkerJob>> jobs;
            {
                std::lock_guard<std::mutex> guard(m_jobsMutex);
                jobs.swap(m_jobs);
            }
            for (const auto& job : jobs)
                job->tunnel->RequestStop();
            for (const auto& job : jobs)
            {
                if (job->thread.joinable())
                    job->thread.join();
            }
            {
                std::lock_guard<std::mutex> guard(m_jobsMutex);
                m_jobs.clear();
            }

            SecureClear(m_bearer);
            SecureZeroMemory(&m_identity, sizeof(m_identity));
            if (m_wsaStarted)
            {
                WSACleanup();
                m_wsaStarted = false;
            }
            {
                std::lock_guard<std::mutex> stateGuard(m_startMutex);
                m_started = false;
                m_loginPort = 0;
                m_worldPort = 0;
            }
        }

    private:
        void StopStartupResources() noexcept
        {
            CloseListener(m_loginListener);
            CloseListener(m_worldListener);
            m_loginPort = 0;
            m_worldPort = 0;
            SecureClear(m_bearer);
            SecureZeroMemory(&m_identity, sizeof(m_identity));
            if (m_wsaStarted)
            {
                WSACleanup();
                m_wsaStarted = false;
            }
        }

        static void CloseListener(SOCKET& listener) noexcept
        {
            if (listener != INVALID_SOCKET)
            {
                closesocket(listener);
                listener = INVALID_SOCKET;
            }
        }

        void AcceptLoop(SOCKET listener, bool login) noexcept
        {
            try
            {
                while (!m_stopping.load())
                {
                    const SOCKET accepted = accept(listener, nullptr, nullptr);
                    if (accepted == INVALID_SOCKET)
                    {
                        const int error = WSAGetLastError();
                        if (m_stopping.load())
                            break;
                        if (error != WSAEWOULDBLOCK && error != WSAEINTR)
                            Log("Local Epoch accept failed.", static_cast<DWORD>(error));
                        ReapFinishedJobs();
                        std::this_thread::sleep_for(std::chrono::milliseconds(25));
                        continue;
                    }

                    ReapFinishedJobs();
                    DispatchAccepted(accepted, login);
                }
                ReapFinishedJobs();
            }
            catch (...)
            {
                Log("Unexpected exception in an Epoch accept worker.");
                m_stopping.store(true);
            }
        }

        void DispatchAccepted(SOCKET accepted, bool login) noexcept
        {
            u_long blocking = 0;
            if (ioctlsocket(accepted, FIONBIO, &blocking) == SOCKET_ERROR)
            {
                const int error = WSAGetLastError();
                closesocket(accepted);
                Log("Could not switch accepted relay socket to blocking mode.", static_cast<DWORD>(error));
                return;
            }

            std::lock_guard<std::mutex> guard(m_jobsMutex);
            if (m_stopping.load() || m_jobs.size() >= kMaxRelayWorkers)
            {
                shutdown(accepted, SD_BOTH);
                closesocket(accepted);
                Log("Relay worker limit reached; refusing another local connection.");
                return;
            }

            std::shared_ptr<WorkerJob> job;
            try
            {
                job = std::make_shared<WorkerJob>();
                job->tunnel = std::make_shared<Tunnel>(
                    accepted,
                    login,
                    m_bearer,
                    m_identity,
                    m_worldPort);
                // Publish the job before starting the thread. If thread creation
                // fails, ReapFinishedJobs() can still safely remove the job.
                m_jobs.push_back(job);
                job->thread = std::thread([job]() {
                    job->tunnel->Run();
                    job->finished.store(true);
                });
            }
            catch (...)
            {
                if (job && job->tunnel)
                {
                    job->tunnel->RequestStop();
                    job->tunnel.reset();
                }
                else
                {
                    shutdown(accepted, SD_BOTH);
                    closesocket(accepted);
                }
                if (job)
                    job->finished.store(true);
                Log("Could not create a relay connection worker.");
            }
        }

        void ReapFinishedJobs() noexcept
        {
            std::lock_guard<std::mutex> guard(m_jobsMutex);
            auto iterator = m_jobs.begin();
            while (iterator != m_jobs.end())
            {
                if ((*iterator)->finished.load())
                {
                    if ((*iterator)->thread.joinable())
                        (*iterator)->thread.join();
                    iterator = m_jobs.erase(iterator);
                }
                else
                {
                    ++iterator;
                }
            }
        }

        std::mutex m_startMutex;
        std::mutex m_jobsMutex;
        std::once_flag m_atexitRegistration;
        std::vector<std::shared_ptr<WorkerJob>> m_jobs;
        std::thread m_loginAcceptThread;
        std::thread m_worldAcceptThread;
        SOCKET m_loginListener = INVALID_SOCKET;
        SOCKET m_worldListener = INVALID_SOCKET;
        std::uint16_t m_loginPort = 0;
        std::uint16_t m_worldPort = 0;
        std::string m_bearer;
        IdentityFrame m_identity;
        std::atomic<bool> m_stopping{ false };
        bool m_started = false;
        bool m_wsaStarted = false;
        bool m_permanentlyStopped = false;
        bool m_stopStarted = false;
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
        const AddressParseResult parsed = ParseEpochAddress(address);
        if (parsed == AddressParseResult::NotEpoch)
            return RouteResult::NotEpoch;
        if (parsed == AddressParseResult::InvalidEpoch)
        {
            Log("Epoch login host was configured with an unsupported port.");
            return RouteResult::Failed;
        }

        RelayState& relay = GetRelayState();
        try
        {
            if (!relay.Start(localLoginPort))
            {
                Log("Could not initialize the Epoch login/world relay.");
                return RouteResult::Failed;
            }
        }
        catch (...)
        {
            relay.Stop();
            Log("An exception interrupted Epoch relay initialization.");
            return RouteResult::Failed;
        }
        return RouteResult::Routed;
    }

    WorldRouteResult GetWorldListenerPort(std::uint16_t& localWorldPort)
    {
        return GetRelayState().GetWorldPort(localWorldPort);
    }

    void Shutdown() noexcept
    {
        GetRelayState().Stop();
    }
}

#endif // WOWDECOMP_ARCH_64

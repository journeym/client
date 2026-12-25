#pragma once

#include <cstdint>

namespace EpochRelay
{
    enum class RouteResult : std::uint8_t
    {
        NotEpoch,
        Routed,
        Failed
    };

    enum class WorldRouteResult : std::uint8_t
    {
        NotActive,
        Routed,
        Failed
    };

    // Starts the two loopback listeners and returns the login listener port.
    // The address is only claimed when it matches the Epoch login endpoint.
    RouteResult PrepareLogin(const char* address, std::uint16_t& localLoginPort);

    // Returns the live world listener port while an Epoch relay session is active.
    WorldRouteResult GetWorldListenerPort(std::uint32_t address, std::uint16_t remotePort, std::uint16_t& localWorldPort);

    WorldRouteResult GetWorldListenerPort(const char* host, std::uint16_t remotePort, std::uint16_t& localWorldPort);

    // Stops listeners and accepted TCP sessions.
    // Also registered with atexit after the relay has started successfully.
    void Shutdown() noexcept;
}

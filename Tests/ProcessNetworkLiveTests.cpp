// Keep Winsock2 before Windows headers in this standalone test translation unit.
#include <winsock2.h>
#include "ProcessResourceMonitor.h"
#include <algorithm>
#include <iostream>
#include <stdexcept>

#pragma comment(lib, "ws2_32.lib")

namespace
{
    struct Winsock
    {
        Winsock()
        {
            WSADATA data{};
            if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
                throw std::runtime_error("Winsock startup");
        }
        ~Winsock() { WSACleanup(); }
    };
    struct UdpSocket
    {
        SOCKET handle{ socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
        ~UdpSocket() { if (handle != INVALID_SOCKET) closesocket(handle); }
    };
}

void TestLiveNetwork(bool required)
{
    CProcessResourceMonitor monitor;
    if (!monitor.StartNetworkMonitoring())
    {
        std::cout << "Live network capture unavailable, Windows error " << monitor.GetNetworkError() << ".\n";
        if (required)
            throw std::runtime_error("live network capture required");
        return;
    }
    Winsock winsock;
    UdpSocket receiver, sender;
    if (receiver.handle == INVALID_SOCKET || sender.handle == INVALID_SOCKET)
        throw std::runtime_error("UDP socket creation");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(receiver.handle, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
        throw std::runtime_error("loopback UDP bind");
    int address_size = sizeof(address);
    getsockname(receiver.handle, reinterpret_cast<sockaddr*>(&address), &address_size);
    DWORD timeout = 1000;
    setsockopt(receiver.handle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

    std::vector<ProcessResourceUsage> processes;
    monitor.Sample(processes); // Establish both CPU and network baselines.
    bool observed = false;
    char payload[4096]{};
    for (int i = 0; i < 120; ++i)
    {
        if (sendto(sender.handle, payload, sizeof(payload), 0, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != sizeof(payload) ||
            recv(receiver.handle, payload, sizeof(payload), 0) != sizeof(payload))
            throw std::runtime_error("local UDP transfer");
        Sleep(20);
        if (i % 10 == 9 && monitor.Sample(processes))
        {
            const auto self = std::find_if(processes.begin(), processes.end(), [](const auto& process) {
                return process.pid == GetCurrentProcessId();
            });
            observed = observed || (self != processes.end() && self->network_available && self->network_bytes_per_second > 0);
        }
    }
    if (!observed)
        throw std::runtime_error("ETW must attribute actual UDP traffic to this process");
    monitor.Reset();
    if (!monitor.StartNetworkMonitoring())
        throw std::runtime_error("ETW session can restart after closing");
    monitor.Reset();
    std::cout << "Live network capture: local UDP traffic attributed correctly; session restart passed.\n";
}

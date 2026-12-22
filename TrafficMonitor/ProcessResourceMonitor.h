#pragma once
#include <Windows.h>
#include <map>
#include <string>
#include <vector>
#include "ProcessNetworkMonitor.h"

enum class ProcessResourceMetric { Cpu, Memory, CommittedMemory, Network };

struct ProcessResourceUsage
{
    DWORD pid{};
    std::wstring name;
    double cpu_percent{};
    bool cpu_available{};
    ULONGLONG working_set_bytes{};
    ULONGLONG committed_bytes{};
    double network_bytes_per_second{};
    bool network_available{};
};

// CPU and memory sampling needs neither process handles nor elevation.
// Optional network sampling requires permission to create a system ETW logger.
// CPU is the fraction of total machine capacity used between two snapshots.
class CProcessResourceMonitor
{
public:
    bool Sample(std::vector<ProcessResourceUsage>& processes);
    void Reset();
    static bool GetProcessImagePath(DWORD pid, std::wstring& path);
    bool StartNetworkMonitoring() { return m_network.Start(); }
    ULONG GetNetworkError() const { return m_network.GetError(); }
    // A zero limit returns every process, which is also the default.
    static std::vector<ProcessResourceUsage> TopProcesses(const std::vector<ProcessResourceUsage>& processes,
                                                         ProcessResourceMetric metric, size_t limit = 0);

private:
    struct CpuSample
    {
        LONGLONG creation_time{};
        ULONGLONG cpu_time{};
    };
    std::map<DWORD, CpuSample> m_previous;
    LONGLONG m_previous_counter{};
    std::vector<ULONG_PTR> m_buffer;
    CProcessNetworkMonitor m_network;
};

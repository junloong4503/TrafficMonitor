#include "stdafx.h"
#include "ProcessResourceMonitor.h"
#include <psapi.h>
#include <stdexcept>

#pragma comment(lib, "psapi.lib")

void TestLiveNetwork(bool required);

namespace
{
    void Check(bool condition, const char* message)
    {
        if (!condition)
            throw std::runtime_error(message);
    }

    void TestRankings()
    {
        Check(CProcessResourceMonitor::TopProcesses({}, ProcessResourceMetric::Cpu).empty(), "empty ranking");
        std::vector<ProcessResourceUsage> processes;
        for (DWORD i = 1; i <= 15; ++i)
            processes.push_back({ i, L"test", static_cast<double>(i), true, 16 - i, i * 100 });
        auto top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Cpu);
        Check(top.size() == 15 && top.front().pid == 15 && top.back().pid == 1, "CPU defaults to all processes descending");
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Memory);
        Check(top.size() == 15 && top.front().pid == 1 && top.back().pid == 15, "working set ranking differs from CPU");
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::CommittedMemory);
        Check(top.size() == 15 && top.front().pid == 15 && top.back().pid == 1, "commit ranking");
        Check(processes.front().pid == 1 && processes.size() == 15, "ranking must not mutate snapshot");
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Cpu, 20);
        Check(top.size() == 15 && top.front().pid == 15 && top.back().pid == 1, "limit above population includes everyone");
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Memory, 0);
        Check(top.size() == 15 && top.front().pid == 1 && top.back().pid == 15, "all processes retain descending ordering");
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::CommittedMemory, 1);
        Check(top.size() == 1 && top.front().pid == 15, "custom process limit");
        for (DWORD i = 16; i <= 125; ++i)
            processes.push_back({ i, L"test", static_cast<double>(i) / 2, true, i, i * 100 });
        for (size_t limit : { 10, 20, 50, 100 })
        {
            top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::CommittedMemory, limit);
            Check(top.size() == limit && top.front().pid == 125 && top.back().pid == 126 - limit, "larger process limits");
        }
        Check(CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Cpu, 0).size() == 125,
              "all processes are available beyond top 100");
        processes = { { 42, L"new", 0, false, 100, 100 }, { 7, L"idle", 0, true, 100, 100 },
                      { 3, L"idle", 0, true, 100, 100 } };
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Cpu);
        Check(top.size() == 3 && top[0].pid == 3 && top[1].pid == 7 && top[2].pid == 42,
              "stable PID tie break and unsampled CPU last");
        processes[0].network_bytes_per_second = 1000000;
        processes[0].network_available = false;
        processes[1].network_bytes_per_second = 1024;
        processes[1].network_available = true;
        processes[2].network_bytes_per_second = 4096;
        processes[2].network_available = true;
        top = CProcessResourceMonitor::TopProcesses(processes, ProcessResourceMetric::Network);
        Check(top.size() == 3 && top[0].pid == 3 && top[1].pid == 7 && top[2].pid == 42,
              "network sorts by traffic, with unavailable measurements last");
    }

    void TestNetworkEvents()
    {
        EVENT_RECORD event{};
        event.EventHeader.ProviderId = { 0x7dd42a49, 0x5329, 0x4832, { 0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88 } };
        event.EventHeader.ProcessId = 999; // Worker PID must not own received bytes.
        ULONG payload[] = { 4321, 65536 };
        event.UserData = payload;
        event.UserDataLength = sizeof(payload);
        DWORD pid{};
        ULONG bytes{};
        for (USHORT id : { 10, 11, 26, 27, 42, 43, 58, 59 })
        {
            event.EventHeader.EventDescriptor.Id = id;
            Check(CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes) && pid == 4321 && bytes == 65536,
                  "TCP/UDP IPv4/IPv6 transfers use payload owner PID and byte size");
        }
        for (USHORT id : { 12, 14, 28, 30, 49 })
        {
            event.EventHeader.EventDescriptor.Id = id;
            Check(!CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes), "non-transfer events are excluded");
        }
        event.EventHeader.EventDescriptor.Id = 10;
        event.UserDataLength = 7;
        Check(!CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes), "truncated network payload rejected");
        event.UserDataLength = sizeof(payload);
        event.EventHeader.EventDescriptor.Version = 1;
        Check(!CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes), "unknown payload version rejected");
        event.EventHeader.EventDescriptor.Version = 0;
        event.EventHeader.ProviderId.Data1 = 0;
        Check(!CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes), "unrelated I/O provider rejected");
        const GUID classic_providers[] = {
            { 0x9a280ac0, 0xc8e0, 0x11d1, { 0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2 } },
            { 0xbf3a50c5, 0xa9c9, 0x4988, { 0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80 } }
        };
        event.EventHeader.EventDescriptor.Id = 0;
        event.EventHeader.EventDescriptor.Version = 2;
        for (const auto& provider : classic_providers)
        {
            event.EventHeader.ProviderId = provider;
            for (BYTE opcode : { 10, 11, 26, 27 })
            {
                event.EventHeader.EventDescriptor.Opcode = opcode;
                Check(CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes) && pid == 4321 && bytes == 65536,
                      "system logger TCP/UDP IPv4/IPv6 payload decoded");
            }
            event.EventHeader.EventDescriptor.Opcode = 14;
            Check(!CProcessNetworkMonitor::TryReadTransfer(event, pid, bytes), "system logger retransmits excluded");
        }
    }

    void TestProcessImagePaths()
    {
        std::wstring path;
        wchar_t module_path[MAX_PATH]{};
        Check(GetModuleFileNameW(nullptr, module_path, MAX_PATH) != 0, "module path fixture");
        Check(CProcessResourceMonitor::GetProcessImagePath(GetCurrentProcessId(), path), "own process path");
        Check(_wcsicmp(path.c_str(), module_path) == 0, "own process path matches the executable");
        Check(!CProcessResourceMonitor::GetProcessImagePath(0xFFFFFFFF, path), "invalid PID has no path");
    }

    const ProcessResourceUsage& Self(const std::vector<ProcessResourceUsage>& processes)
    {
        const auto self = std::find_if(processes.begin(), processes.end(), [](const auto& process) {
            return process.pid == GetCurrentProcessId();
        });
        Check(self != processes.end(), "snapshot contains current process");
        return *self;
    }

    void TestLiveSampling()
    {
        CProcessResourceMonitor monitor;
        std::vector<ProcessResourceUsage> processes;
        Check(monitor.Sample(processes), "native process query succeeds");
        Check(!Self(processes).cpu_available, "first sample seeds CPU counters");
        Check(Self(processes).name.find(L"ProcessResourceMonitorTests") != std::wstring::npos, "native image name layout");
        Check(std::none_of(processes.begin(), processes.end(), [](const auto& process) { return process.pid == 0; }),
              "idle process excluded");

        // Hold a private, resident allocation so both memory counters can be compared
        // with the public PSAPI values for this process, without access restrictions.
        constexpr SIZE_T allocation_size = 32 * 1024 * 1024;
        auto memory = static_cast<BYTE*>(VirtualAlloc(nullptr, allocation_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        Check(memory != nullptr, "allocate memory fixture");
        for (SIZE_T i = 0; i < allocation_size; i += 4096)
            memory[i] = 1;

        const ULONGLONG deadline = GetTickCount64() + 250;
        volatile unsigned long work = 0;
        while (GetTickCount64() < deadline)
            work = work * 1664525UL + 1013904223UL;
        Check(monitor.Sample(processes), "second query succeeds");
        const auto self = Self(processes);
        Check(self.cpu_available && self.cpu_percent > 0 && self.cpu_percent <= 100, "CPU delta under actual load");
        PROCESS_MEMORY_COUNTERS_EX counters{};
        counters.cb = sizeof(counters);
        Check(GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters)) != FALSE,
              "public memory query succeeds");
        const auto difference = [](ULONGLONG a, ULONGLONG b) { return a > b ? a - b : b - a; };
        Check(self.working_set_bytes >= allocation_size && difference(self.working_set_bytes, counters.WorkingSetSize) < 8 * 1024 * 1024,
              "native working set agrees with PSAPI");
        Check(self.committed_bytes >= allocation_size && difference(self.committed_bytes, counters.PrivateUsage) < 8 * 1024 * 1024,
              "native private commit agrees with PSAPI");
        VirtualFree(memory, 0, MEM_RELEASE);
        monitor.Reset();
        Check(monitor.Sample(processes) && !Self(processes).cpu_available, "reopen resets CPU baseline");
        std::cout << "Live sample: " << processes.size() << " processes; CPU under load " << self.cpu_percent << "%\n";
    }
}

int main(int argc, char** argv)
{
    try
    {
        TestRankings();
        TestNetworkEvents();
        TestProcessImagePaths();
        TestLiveSampling();
        TestLiveNetwork(argc > 1 && std::string(argv[1]) == "--require-network");
        std::cout << "Process resource monitor tests passed.\n";
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "FAILED: " << error.what() << '\n';
        return 1;
    }
}

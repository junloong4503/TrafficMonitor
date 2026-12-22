#include "stdafx.h"
#include "ProcessResourceMonitor.h"

namespace
{
    // SYSTEM_PROCESS_INFORMATION's fixed prefix, through PrivatePageCount.
    // Pointer-sized fields follow the native ABI (also used by WOW64 queries).
    struct NativeProcessInfo
    {
        ULONG next_offset;
        ULONG thread_count;
        BYTE reserved[24];
        LARGE_INTEGER creation_time;
        LARGE_INTEGER user_time;
        LARGE_INTEGER kernel_time;
        struct { USHORT length; USHORT maximum_length; PWSTR buffer; } image_name;
        LONG base_priority;
        HANDLE pid;
        HANDLE parent_pid;
        ULONG handle_count;
        ULONG session_id;
        ULONG_PTR process_key;
        SIZE_T peak_virtual_size;
        SIZE_T virtual_size;
        ULONG page_fault_count;
        SIZE_T peak_working_set_size;
        SIZE_T working_set_size;
        SIZE_T quota_peak_paged_pool_usage;
        SIZE_T quota_paged_pool_usage;
        SIZE_T quota_peak_nonpaged_pool_usage;
        SIZE_T quota_nonpaged_pool_usage;
        SIZE_T pagefile_usage;
        SIZE_T peak_pagefile_usage;
        SIZE_T private_page_count;
    };
    static_assert(offsetof(NativeProcessInfo, creation_time) == 32);
    static_assert(offsetof(NativeProcessInfo, private_page_count) == (sizeof(void*) == 8 ? 200 : 132));

    using QuerySystemInformation = LONG (NTAPI*)(ULONG, PVOID, ULONG, PULONG);

    DWORD ProcessorCount()
    {
        using GetProcessorCount = DWORD (WINAPI*)(WORD);
        const auto get_count = reinterpret_cast<GetProcessorCount>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetActiveProcessorCount"));
        if (get_count != nullptr)
            return (std::max)(1UL, get_count(0xffff)); // ALL_PROCESSOR_GROUPS
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        return (std::max)(1UL, info.dwNumberOfProcessors);
    }
}

bool CProcessResourceMonitor::Sample(std::vector<ProcessResourceUsage>& processes)
{
    static const auto query = reinterpret_cast<QuerySystemInformation>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (query == nullptr)
        return false;

    constexpr ULONG max_buffer_size = 64 * 1024 * 1024;
    if (m_buffer.empty())
        m_buffer.resize(256 * 1024 / sizeof(ULONG_PTR));
    ULONG returned_size{};
    for (;;)
    {
        const ULONG buffer_size = static_cast<ULONG>(m_buffer.size() * sizeof(ULONG_PTR));
        const LONG status = query(5 /* SystemProcessInformation */, m_buffer.data(), buffer_size, &returned_size);
        if (status >= 0)
            break;
        if (status != static_cast<LONG>(0xc0000004) /* STATUS_INFO_LENGTH_MISMATCH */)
            return false;
        const ULONG new_size = (std::max)(returned_size, buffer_size * 2);
        if (new_size > max_buffer_size)
            return false;
        m_buffer.resize((new_size + sizeof(ULONG_PTR) - 1) / sizeof(ULONG_PTR));
    }

    LARGE_INTEGER counter{}, frequency{};
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    const double elapsed_cpu_ticks = m_previous_counter != 0 && counter.QuadPart > m_previous_counter
        ? static_cast<double>(counter.QuadPart - m_previous_counter) / frequency.QuadPart * 10000000.0 * ProcessorCount()
        : 0.0;

    std::vector<ProcessResourceUsage> result;
    const auto network = m_network.TakeSnapshot();
    std::map<DWORD, CpuSample> current;
    const auto begin = reinterpret_cast<const BYTE*>(m_buffer.data());
    const size_t size = returned_size;
    if (size > m_buffer.size() * sizeof(ULONG_PTR))
        return false;
    size_t offset{};
    for (;;)
    {
        if (offset > size || size - offset < sizeof(NativeProcessInfo))
            return false;
        const auto& info = *reinterpret_cast<const NativeProcessInfo*>(begin + offset);
        const DWORD pid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(info.pid));
        // PID 0 is idle time, not a resource-consuming process.
        if (pid != 0)
        {
            ProcessResourceUsage row;
            row.pid = pid;
            const auto name_address = reinterpret_cast<ULONG_PTR>(info.image_name.buffer);
            const auto buffer_address = reinterpret_cast<ULONG_PTR>(begin);
            if (name_address >= buffer_address && name_address - buffer_address <= size &&
                info.image_name.length <= size - (name_address - buffer_address))
                row.name.assign(info.image_name.buffer, info.image_name.length / sizeof(wchar_t));
            if (row.name.empty())
                row.name = pid == 4 ? L"System" : L"PID " + std::to_wstring(pid);
            row.working_set_bytes = info.working_set_size;
            // PrivatePageCount is the process commit charge, in bytes.
            row.committed_bytes = info.private_page_count;
            const ULONGLONG cpu_time = info.user_time.QuadPart + info.kernel_time.QuadPart;
            const auto previous = m_previous.find(pid);
            if (elapsed_cpu_ticks > 0 && previous != m_previous.end() &&
                previous->second.creation_time == info.creation_time.QuadPart && cpu_time >= previous->second.cpu_time)
            {
                row.cpu_percent = (std::min)(100.0, (cpu_time - previous->second.cpu_time) * 100.0 / elapsed_cpu_ticks);
                row.cpu_available = true;
            }
            current.emplace(pid, CpuSample{ info.creation_time.QuadPart, cpu_time });
            if (network.available && previous != m_previous.end() &&
                previous->second.creation_time == info.creation_time.QuadPart)
            {
                row.network_available = true;
                const auto traffic = network.bytes.find(pid);
                if (traffic != network.bytes.end())
                    row.network_bytes_per_second = traffic->second / network.seconds;
            }
            result.push_back(std::move(row));
        }
        if (info.next_offset == 0)
            break;
        if (info.next_offset < sizeof(NativeProcessInfo) || info.next_offset > size - offset)
            return false;
        offset += info.next_offset;
    }
    m_previous = std::move(current);
    m_previous_counter = counter.QuadPart;
    processes = std::move(result);
    return true;
}

void CProcessResourceMonitor::Reset()
{
    m_network.Stop();
    m_previous.clear();
    m_previous_counter = 0;
}

bool CProcessResourceMonitor::GetProcessImagePath(DWORD pid, std::wstring& path)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr)
        return false;
    std::wstring buffer(32768, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    const bool ok = QueryFullProcessImageNameW(process, 0, &buffer[0], &size) != FALSE;
    CloseHandle(process);
    if (!ok)
        return false;
    buffer.resize(size);
    path = std::move(buffer);
    return true;
}

std::vector<ProcessResourceUsage> CProcessResourceMonitor::TopProcesses(
    const std::vector<ProcessResourceUsage>& processes, ProcessResourceMetric metric, size_t limit)
{
    auto result = processes;
    std::sort(result.begin(), result.end(), [metric](const ProcessResourceUsage& left, const ProcessResourceUsage& right) {
        if (metric == ProcessResourceMetric::Cpu)
        {
            if (left.cpu_available != right.cpu_available)
                return left.cpu_available;
            if (left.cpu_percent != right.cpu_percent)
                return left.cpu_percent > right.cpu_percent;
        }
        else if (metric == ProcessResourceMetric::Network)
        {
            if (left.network_available != right.network_available)
                return left.network_available;
            if (left.network_bytes_per_second != right.network_bytes_per_second)
                return left.network_bytes_per_second > right.network_bytes_per_second;
        }
        else
        {
            const auto left_value = metric == ProcessResourceMetric::Memory ? left.working_set_bytes : left.committed_bytes;
            const auto right_value = metric == ProcessResourceMetric::Memory ? right.working_set_bytes : right.committed_bytes;
            if (left_value != right_value)
                return left_value > right_value;
        }
        return left.pid < right.pid;
    });
    if (limit != 0 && result.size() > limit)
        result.resize(limit);
    return result;
}

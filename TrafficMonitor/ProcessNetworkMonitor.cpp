#include "stdafx.h"
#include "ProcessNetworkMonitor.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

namespace
{
    // Microsoft-Windows-Kernel-Network; manifest transfer events share a
    // UInt32 PID / UInt32 size prefix on both 32-bit and 64-bit Windows.
    const GUID network_provider{ 0x7dd42a49, 0x5329, 0x4832, { 0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88 } };
    const GUID tcp_provider{ 0x9a280ac0, 0xc8e0, 0x11d1, { 0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2 } };
    const GUID udp_provider{ 0xbf3a50c5, 0xa9c9, 0x4988, { 0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80 } };

    class ProfilePrivilege
    {
    public:
        ProfilePrivilege()
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &m_token))
                return;
            TOKEN_PRIVILEGES privileges{};
            privileges.PrivilegeCount = 1;
            if (!LookupPrivilegeValueW(nullptr, SE_SYSTEM_PROFILE_NAME, &privileges.Privileges[0].Luid))
                return;
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            DWORD size = sizeof(m_previous);
            m_changed = AdjustTokenPrivileges(m_token, FALSE, &privileges, sizeof(m_previous), &m_previous, &size) &&
                GetLastError() == ERROR_SUCCESS;
        }
        ~ProfilePrivilege()
        {
            if (m_changed)
                AdjustTokenPrivileges(m_token, FALSE, &m_previous, 0, nullptr, nullptr);
            if (m_token != nullptr)
                CloseHandle(m_token);
        }
    private:
        HANDLE m_token{};
        TOKEN_PRIVILEGES m_previous{};
        bool m_changed{};
    };
}

CProcessNetworkMonitor::~CProcessNetworkMonitor()
{
    Stop();
}

bool CProcessNetworkMonitor::Start()
{
    Stop();
    m_session_name = L"TrafficMonitor.ResourceNetwork." + std::to_wstring(GetCurrentProcessId()) +
        L"." + std::to_wstring(GetTickCount64());
    const size_t bytes = sizeof(EVENT_TRACE_PROPERTIES) + (m_session_name.size() + 1) * sizeof(wchar_t);
    m_properties.assign((bytes + sizeof(ULONG_PTR) - 1) / sizeof(ULONG_PTR), 0);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(m_properties.data());
    properties->Wnode.BufferSize = static_cast<ULONG>(m_properties.size() * sizeof(ULONG_PTR));
    properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties->Wnode.ClientContext = 1; // QPC clock
    // Windows 8+ permits independent system loggers with a new GUID and name.
    // Do not take over the shared NT Kernel Logger used by other applications.
    if (FAILED(CoCreateGuid(&properties->Wnode.Guid)))
    {
        m_error = ERROR_GEN_FAILURE;
        return false;
    }
    properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
    properties->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
    properties->BufferSize = 64; // KiB per ETW buffer
    properties->MinimumBuffers = 4;
    properties->MaximumBuffers = 64;
    properties->FlushTimer = 1;
    properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    ProfilePrivilege privilege;
    ULONG error = StartTraceW(&m_session, m_session_name.c_str(), properties);
    if (error != ERROR_SUCCESS)
    {
        m_session = 0;
        m_error = error;
        return false;
    }
    EVENT_TRACE_LOGFILEW logfile{};
    logfile.LoggerName = const_cast<LPWSTR>(m_session_name.c_str());
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = &CProcessNetworkMonitor::OnEvent;
    logfile.BufferCallback = &CProcessNetworkMonitor::OnBuffer;
    logfile.Context = this;
    m_trace = OpenTraceW(&logfile);
    if (m_trace == INVALID_PROCESSTRACE_HANDLE)
    {
        error = GetLastError();
        Stop();
        m_error = error;
        return false;
    }
    m_error = ERROR_SUCCESS;
    m_stopping = false;
    try
    {
        m_thread = std::thread([this] {
            TRACEHANDLE trace = m_trace;
            const ULONG result = ProcessTrace(&trace, 1, nullptr, nullptr);
            if (!m_stopping)
                m_error = result == ERROR_SUCCESS ? ERROR_WMI_INSTANCE_NOT_FOUND : result;
        });
    }
    catch (const std::system_error&)
    {
        Stop();
        m_error = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    return true;
}

void CProcessNetworkMonitor::Stop()
{
    m_stopping = true;
    // Stop only the session created by this instance, never a pre-existing logger.
    if (m_session != 0)
    {
        ProfilePrivilege privilege;
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(m_properties.data());
        ControlTraceW(m_session, m_session_name.c_str(), properties, EVENT_TRACE_CONTROL_STOP);
        m_session = 0;
    }
    if (m_trace != INVALID_PROCESSTRACE_HANDLE)
    {
        CloseTrace(m_trace);
        // The worker uses its own copy of the trace handle.
    }
    if (m_thread.joinable())
        m_thread.join();
    m_trace = INVALID_PROCESSTRACE_HANDLE;
    std::lock_guard<std::mutex> lock(m_mutex);
    m_bytes.clear();
    m_previous_counter = 0;
    m_events_lost = 0;
    m_previous_events_lost = 0;
    m_error = ERROR_NOT_READY;
}

bool CProcessNetworkMonitor::TryReadTransfer(const EVENT_RECORD& event, DWORD& pid, ULONG& bytes)
{
    if (event.UserData == nullptr || event.UserDataLength < 8)
        return false;
    const auto& descriptor = event.EventHeader.EventDescriptor;
    if (IsEqualGUID(event.EventHeader.ProviderId, network_provider) && descriptor.Version == 0)
    {
        switch (descriptor.Id)
        {
        case 10: case 11: case 26: case 27: // TCP IPv4 / IPv6
        case 42: case 43: case 58: case 59: // UDP IPv4 / IPv6
            break;
        default:
            return false;
        }
    }
    else if ((IsEqualGUID(event.EventHeader.ProviderId, tcp_provider) || IsEqualGUID(event.EventHeader.ProviderId, udp_provider)) &&
             (descriptor.Version == 1 || descriptor.Version == 2))
    {
        if (descriptor.Opcode != 10 && descriptor.Opcode != 11 && descriptor.Opcode != 26 && descriptor.Opcode != 27)
            return false;
    }
    else
        return false;
    ULONG fields[2];
    memcpy(fields, event.UserData, sizeof(fields));
    pid = fields[0];
    bytes = fields[1];
    return pid != 0;
}

void WINAPI CProcessNetworkMonitor::OnEvent(EVENT_RECORD* event)
{
    auto* monitor = static_cast<CProcessNetworkMonitor*>(event->UserContext);
    DWORD pid{};
    ULONG bytes{};
    if (monitor != nullptr && TryReadTransfer(*event, pid, bytes))
    {
        try
        {
            std::lock_guard<std::mutex> lock(monitor->m_mutex);
            monitor->m_bytes[pid] += bytes;
        }
        catch (const std::bad_alloc&)
        {
            monitor->m_error = ERROR_NOT_ENOUGH_MEMORY;
        }
    }
}

ULONG WINAPI CProcessNetworkMonitor::OnBuffer(EVENT_TRACE_LOGFILEW* buffer)
{
    if (auto* monitor = static_cast<CProcessNetworkMonitor*>(buffer->Context))
        monitor->m_events_lost = buffer->EventsLost;
    return TRUE;
}

CProcessNetworkMonitor::Snapshot CProcessNetworkMonitor::TakeSnapshot()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    LARGE_INTEGER counter{}, frequency{};
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    Snapshot snapshot;
    if (m_previous_counter != 0 && counter.QuadPart > m_previous_counter)
        snapshot.seconds = static_cast<double>(counter.QuadPart - m_previous_counter) / frequency.QuadPart;
    const ULONG lost = m_events_lost.load();
    snapshot.available = m_error == ERROR_SUCCESS && snapshot.seconds > 0 && lost == m_previous_events_lost;
    snapshot.bytes.swap(m_bytes);
    m_previous_events_lost = lost;
    m_previous_counter = counter.QuadPart;
    return snapshot;
}

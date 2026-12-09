#pragma once
#include <Windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// A private, real-time ETW session. Only per-PID byte counts are retained.
class CProcessNetworkMonitor
{
public:
    struct Snapshot
    {
        bool available{};
        double seconds{};
        std::map<DWORD, ULONGLONG> bytes;
    };

    CProcessNetworkMonitor() = default;
    ~CProcessNetworkMonitor();
    bool Start();
    void Stop();
    Snapshot TakeSnapshot();
    ULONG GetError() const { return m_error.load(); }

    // The payload PID identifies the socket owner; EventHeader.ProcessId can
    // identify the system worker delivering a receive event instead.
    static bool TryReadTransfer(const EVENT_RECORD& event, DWORD& pid, ULONG& bytes);

private:
    static void WINAPI OnEvent(EVENT_RECORD* event);
    static ULONG WINAPI OnBuffer(EVENT_TRACE_LOGFILEW* buffer);
    TRACEHANDLE m_session{};
    TRACEHANDLE m_trace{ INVALID_PROCESSTRACE_HANDLE };
    std::wstring m_session_name;
    std::vector<ULONG_PTR> m_properties;
    std::thread m_thread;
    std::mutex m_mutex;
    std::map<DWORD, ULONGLONG> m_bytes;
    LONGLONG m_previous_counter{};
    std::atomic<ULONG> m_error{ ERROR_NOT_READY };
    std::atomic<ULONG> m_events_lost{};
    std::atomic<bool> m_stopping{ true };
    ULONG m_previous_events_lost{};
};

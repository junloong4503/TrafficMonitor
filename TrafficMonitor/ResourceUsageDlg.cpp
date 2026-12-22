#include "stdafx.h"
#include "ResourceUsageDlg.h"
#include "TrafficMonitor.h"
#include "Common.h"
#include "IniHelper.h"

namespace
{
    constexpr UINT_PTR refresh_timer = 1;
    constexpr UINT_PTR initial_sample_timer = 2;
    constexpr UINT intervals[] = { 500, 1000, 2000, 5000, 10000 };
    constexpr UINT process_limits[] = { 10, 20, 50, 100, 0 };
    constexpr UINT sort_command = 100;
    constexpr UINT interval_command = 200;
    constexpr UINT limit_command = 300;
    constexpr UINT refresh_command = 400;
    constexpr UINT open_location_command = 500;
}

CResourceUsageDlg::CResourceUsageDlg() : CBaseDialog(IDD_RESOURCE_USAGE_DIALOG)
{
}

BEGIN_MESSAGE_MAP(CResourceUsageDlg, CBaseDialog)
    ON_WM_TIMER()
    ON_WM_DESTROY()
    ON_WM_CONTEXTMENU()
    ON_NOTIFY(LVN_COLUMNCLICK, IDC_RESOURCE_LIST, &CResourceUsageDlg::OnColumnClick)
END_MESSAGE_MAP()

void CResourceUsageDlg::DoDataExchange(CDataExchange* pDX)
{
    CBaseDialog::DoDataExchange(pDX);
    DDX_Control(pDX, IDC_RESOURCE_LIST, m_list);
}

void CResourceUsageDlg::Show(ProcessResourceMetric metric, CWnd* owner)
{
    m_metric = metric;
    if (!IsWindow(GetSafeHwnd()) && !Create(IDD_RESOURCE_USAGE_DIALOG, owner))
        return;
    SelectMetric(metric);
    ShowWindow(SW_RESTORE);
    SetForegroundWindow();
}

BOOL CResourceUsageDlg::OnInitDialog()
{
    CBaseDialog::OnInitDialog();
    SetIcon(theApp.GetMenuIcon(IDI_INFO), FALSE);
    m_sample_ok = false;
    m_monitor.Reset();
    m_monitor.StartNetworkMonitoring();
    m_processes.clear();
    m_list.SetExtendedStyle(m_list.GetExtendedStyle() | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES);
    m_list.InsertColumn(0, CCommon::LoadText(IDS_RESOURCE_PROCESS), LVCFMT_LEFT, DPI(175));
    m_list.InsertColumn(1, L"PID", LVCFMT_RIGHT, DPI(65));
    m_list.InsertColumn(2, L"CPU (%)", LVCFMT_RIGHT, DPI(85));
    m_list.InsertColumn(3, CCommon::LoadText(IDS_MEMORY) + L" (MiB)", LVCFMT_RIGHT, DPI(120));
    m_list.InsertColumn(4, CCommon::LoadText(IDS_COMMITTED_MEMORY) + L" (MiB)", LVCFMT_RIGHT, DPI(160));
    m_list.InsertColumn(5, CCommon::LoadText(IDS_RESOURCE_NETWORK), LVCFMT_RIGHT, DPI(130));
    CIniHelper ini(theApp.m_config_path);
    const int saved_interval = ini.GetInt(L"resource_usage", L"refresh_interval_ms", 1000);
    m_interval_ms = 1000;
    for (UINT interval : intervals)
    {
        if (interval == saved_interval)
            m_interval_ms = interval;
    }

    const int saved_limit = ini.GetInt(L"resource_usage", L"process_limit", 0);
    m_process_limit = 0;
    for (UINT limit : process_limits)
    {
        if (limit == saved_limit)
            m_process_limit = limit;
    }

    SelectMetric(m_metric);
    Refresh();
    // The first snapshot seeds CPU counters. Take the second without blocking UI.
    SetTimer(initial_sample_timer, 250, nullptr);
    SetTimer(refresh_timer, m_interval_ms, nullptr);
    return TRUE;
}

void CResourceUsageDlg::SelectMetric(ProcessResourceMetric metric)
{
    m_metric = metric;
    for (int i = 0; i < m_list.GetHeaderCtrl()->GetItemCount(); ++i)
    {
        HDITEM item{};
        item.mask = HDI_FORMAT;
        m_list.GetHeaderCtrl()->GetItem(i, &item);
        item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == static_cast<int>(metric) + 2)
            item.fmt |= HDF_SORTDOWN;
        m_list.GetHeaderCtrl()->SetItem(i, &item);
    }
    Render(false);
}

void CResourceUsageDlg::Refresh()
{
    m_sample_ok = m_monitor.Sample(m_processes);
    Render();
}

void CResourceUsageDlg::Render(bool preserve_scroll)
{
    const int top_index = preserve_scroll ? m_list.GetTopIndex() : 0;
    DWORD selected_pid{};
    const int selected = m_list.GetNextItem(-1, LVNI_SELECTED);
    if (selected >= 0)
        selected_pid = static_cast<DWORD>(m_list.GetItemData(selected));
    m_list.SetRedraw(FALSE);
    m_list.DeleteAllItems();
    if (m_sample_ok)
    {
        const auto top = CProcessResourceMonitor::TopProcesses(m_processes, m_metric, m_process_limit);
        for (const auto& process : top)
        {
            const int row = m_list.InsertItem(m_list.GetItemCount(), process.name.c_str());
            m_list.SetItemData(row, process.pid);
            CString text;
            text.Format(L"%lu", process.pid);
            m_list.SetItemText(row, 1, text);
            text = L"\x2014";
            if (process.cpu_available)
                text.Format(L"%.1f", process.cpu_percent);
            m_list.SetItemText(row, 2, text);
            text.Format(L"%.1f", process.working_set_bytes / 1048576.0);
            m_list.SetItemText(row, 3, text);
            text.Format(L"%.1f", process.committed_bytes / 1048576.0);
            m_list.SetItemText(row, 4, text);
            text = L"\x2014";
            if (process.network_available)
                text = CCommon::DataSizeToString(static_cast<ULONGLONG>(process.network_bytes_per_second)) + L"/s";
            m_list.SetItemText(row, 5, text);
            if (process.pid == selected_pid)
                m_list.SetItemState(row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    // Keep longer lists usable while their data refreshes in the background.
    CRect row_rect;
    if (m_list.GetItemRect(0, &row_rect, LVIR_BOUNDS))
    {
        const int target_index = (std::min)(top_index, (std::max)(0, m_list.GetItemCount() - 1));
        m_list.Scroll(CSize(0, (target_index - m_list.GetTopIndex()) * row_rect.Height()));
    }
    m_list.SetRedraw(TRUE);
    m_list.Invalidate();
    CString status;
    if (m_sample_ok)
    {
        status.Format(CCommon::LoadText(IDS_RESOURCE_STATUS), m_list.GetItemCount(), m_interval_ms / 1000.0);
        status += L"\r\n";
        const ULONG network_error = m_monitor.GetNetworkError();
        if (network_error == ERROR_SUCCESS)
            status += CCommon::LoadText(IDS_RESOURCE_NETWORK_NOTE);
        else if (network_error == ERROR_ACCESS_DENIED || network_error == ERROR_PRIVILEGE_NOT_HELD)
            status += CCommon::LoadText(IDS_RESOURCE_NETWORK_ACCESS_DENIED);
        else
        {
            CString error;
            error.Format(CCommon::LoadText(IDS_RESOURCE_NETWORK_UNAVAILABLE), network_error);
            status += error;
        }
    }
    else
        status = CCommon::LoadText(IDS_RESOURCE_SAMPLE_FAILED);
    SetDlgItemText(IDC_RESOURCE_STATUS, status);
}

void CResourceUsageDlg::OnColumnClick(NMHDR* header, LRESULT* result)
{
    const int column = reinterpret_cast<NMLISTVIEW*>(header)->iSubItem;
    if (column >= 2 && column <= 5)
        SelectMetric(static_cast<ProcessResourceMetric>(column - 2));
    *result = 0;
}

void CResourceUsageDlg::OnContextMenu(CWnd* window, CPoint point)
{
    DWORD target_pid{};
    if (point == CPoint(-1, -1))
    {
        CRect rect;
        m_list.GetWindowRect(&rect);
        point = rect.CenterPoint();
        const int selected = m_list.GetNextItem(-1, LVNI_SELECTED);
        if (selected >= 0)
            target_pid = static_cast<DWORD>(m_list.GetItemData(selected));
    }
    else
    {
        CPoint client_point = point;
        m_list.ScreenToClient(&client_point);
        const int clicked = m_list.HitTest(client_point);
        if (clicked >= 0)
        {
            m_list.SetItemState(-1, 0, LVIS_SELECTED);
            m_list.SetItemState(clicked, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            target_pid = static_cast<DWORD>(m_list.GetItemData(clicked));
        }
        else
        {
            const int selected = m_list.GetNextItem(-1, LVNI_SELECTED);
            if (selected >= 0)
                target_pid = static_cast<DWORD>(m_list.GetItemData(selected));
        }
    }
    std::wstring target_path;
    if (target_pid != 0)
        CProcessResourceMonitor::GetProcessImagePath(target_pid, target_path);
    CMenu menu, sorting, refresh, count;
    menu.CreatePopupMenu();
    menu.AppendMenu(MF_STRING | (!target_path.empty() ? 0 : MF_GRAYED), open_location_command, CCommon::LoadText(IDS_RESOURCE_OPEN_LOCATION));
    menu.AppendMenu(MF_SEPARATOR);
    sorting.CreatePopupMenu();
    refresh.CreatePopupMenu();
    count.CreatePopupMenu();
    const wchar_t* metrics[] = { IDS_CPU_USAGE, IDS_MEMORY, IDS_COMMITTED_MEMORY, IDS_RESOURCE_NETWORK };
    for (UINT i = 0; i < _countof(metrics); ++i)
        sorting.AppendMenu(MF_STRING | (static_cast<UINT>(m_metric) == i ? MF_CHECKED : 0),
                           sort_command + i, CCommon::LoadText(metrics[i]));
    for (UINT i = 0; i < _countof(intervals); ++i)
    {
        CString text;
        text.Format(L"%g s", intervals[i] / 1000.0);
        refresh.AppendMenu(MF_STRING | (m_interval_ms == intervals[i] ? MF_CHECKED : 0), interval_command + i, text);
    }
    for (UINT i = 0; i < _countof(process_limits); ++i)
    {
        CString text;
        if (process_limits[i] == 0)
            text = CCommon::LoadText(IDS_RESOURCE_ALL);
        else
            text.Format(L"Top %u", process_limits[i]);
        count.AppendMenu(MF_STRING | (m_process_limit == process_limits[i] ? MF_CHECKED : 0), limit_command + i, text);
    }
    menu.AppendMenu(MF_POPUP, reinterpret_cast<UINT_PTR>(sorting.GetSafeHmenu()), CCommon::LoadText(L"TXT_RESOURCE_SORT_BY"));
    menu.AppendMenu(MF_POPUP, reinterpret_cast<UINT_PTR>(refresh.GetSafeHmenu()), CCommon::LoadText(L"TXT_RESOURCE_REFRESH"));
    menu.AppendMenu(MF_POPUP, reinterpret_cast<UINT_PTR>(count.GetSafeHmenu()), CCommon::LoadText(L"TXT_RESOURCE_LIMIT"));
    menu.AppendMenu(MF_SEPARATOR);
    menu.AppendMenu(MF_STRING, refresh_command, CCommon::LoadText(IDS_RESOURCE_REFRESH_NOW));
    // Popup menu owns its submenus; avoid a second DestroyMenu in their wrappers.
    sorting.Detach();
    refresh.Detach();
    count.Detach();
    const UINT command = menu.TrackPopupMenu(TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, this);
    if (command >= sort_command && command < sort_command + _countof(metrics))
        SelectMetric(static_cast<ProcessResourceMetric>(command - sort_command));
    else if (command >= interval_command && command < interval_command + _countof(intervals))
    {
        m_interval_ms = intervals[command - interval_command];
        SetTimer(refresh_timer, m_interval_ms, nullptr);
        SavePreferences();
        Render();
    }
    else if (command >= limit_command && command < limit_command + _countof(process_limits))
    {
        m_process_limit = process_limits[command - limit_command];
        SavePreferences();
        Render();
    }
    else if (command == refresh_command)
        Refresh();
    else if (command == open_location_command && !target_path.empty())
    {
        const std::wstring args = L"/select,\"" + target_path + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    }
}

void CResourceUsageDlg::SavePreferences()
{
    CIniHelper ini(theApp.m_config_path);
    ini.WriteInt(L"resource_usage", L"refresh_interval_ms", m_interval_ms);
    ini.WriteInt(L"resource_usage", L"process_limit", m_process_limit);
    ini.Save();
}

void CResourceUsageDlg::OnTimer(UINT_PTR timer)
{
    if (timer == initial_sample_timer)
        KillTimer(initial_sample_timer);
    if (timer == refresh_timer || timer == initial_sample_timer)
        Refresh();
    CBaseDialog::OnTimer(timer);
}

void CResourceUsageDlg::OnOK()
{
    OnCancel();
}

void CResourceUsageDlg::OnCancel()
{
    DestroyWindow();
}

void CResourceUsageDlg::OnDestroy()
{
    KillTimer(refresh_timer);
    KillTimer(initial_sample_timer);
    m_monitor.Reset();
    m_processes.clear();
    CBaseDialog::OnDestroy();
}

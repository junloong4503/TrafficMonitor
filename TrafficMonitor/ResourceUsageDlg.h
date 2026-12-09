#pragma once
#include "BaseDialog.h"
#include "ProcessResourceMonitor.h"

class CResourceUsageDlg : public CBaseDialog
{
public:
    CResourceUsageDlg();
    void Show(ProcessResourceMetric metric, CWnd* owner);

protected:
    BOOL OnInitDialog() override;
    void DoDataExchange(CDataExchange* pDX) override;
    CString GetDialogName() const override { return L"ResourceUsageDlg"; }
    void OnOK() override;
    void OnCancel() override;
    afx_msg void OnTimer(UINT_PTR timer);
    afx_msg void OnContextMenu(CWnd* window, CPoint point);
    afx_msg void OnColumnClick(NMHDR* header, LRESULT* result);
    afx_msg void OnDestroy();
    DECLARE_MESSAGE_MAP()

private:
    void Refresh();
    void Render(bool preserve_scroll = true);
    void SelectMetric(ProcessResourceMetric metric);
    void SavePreferences();
    CListCtrl m_list;
    CProcessResourceMonitor m_monitor;
    std::vector<ProcessResourceUsage> m_processes;
    ProcessResourceMetric m_metric{ ProcessResourceMetric::Cpu };
    UINT m_interval_ms{ 1000 };
    UINT m_process_limit{}; // Zero means all processes, the default.
    bool m_sample_ok{};
};

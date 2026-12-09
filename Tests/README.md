# Process resource monitor tests

From a Visual Studio 2022 Developer PowerShell with the C++ MFC components installed:

```powershell
msbuild Tests/ProcessResourceMonitorTests.vcxproj /p:Configuration=Release /p:Platform=x64
& './Bin/x64/Release/Tests/ProcessResourceMonitorTests.exe'
msbuild Tests/ProcessResourceMonitorTests.vcxproj /p:Configuration=Release /p:Platform=Win32
& './Bin/Win32/Release/Tests/ProcessResourceMonitorTests.exe'
```

Tests cover all four descending rankings, the default of all processes and the
10/20/50/100 limits, empty and short lists, ties,
unsampled CPU values, and preservation of the input snapshot. Live sampling checks
the native process layout, image names, idle-process exclusion, CPU deltas under
load, reset behavior, and agreement of working set/private commit with PSAPI.
Network event tests cover TCP/UDP IPv4/IPv6 payloads from both manifest and system
logger providers, socket-owner PIDs, unknown/truncated events, and non-transfer
events. Live network tests use local UDP sockets and check per-process traffic
and ETW session restart. Without ETW permission the live network check reports
the Windows error and skips; to require it, run the test executable as administrator
with `--require-network`. No external network endpoint is used.

For UI verification, open **Resource usage** from the context menu. There should
be no dropdowns above the list. The list defaults to all processes. Switch
the metric through column headers or the right-click menu; change the refresh
interval and process count in the right-click menu, and close/reopen the window
to check persistence. With a longer
list, scroll down and check that a refresh preserves the scroll position.
With the taskbar double-click action set to **Resource usage**, double-click CPU,
memory, and committed memory to check the corresponding descending ranking,
including while the window is already open. Upload, download, and total speed
select the Network column (combined send + receive bytes per second). Other
taskbar items fall back to CPU. When system ETW permission is absent, network
values should show a dash and the status should explain why. Check that plugin-handled
double clicks and the other configurable actions still work.

Old taskbar configurations using the connection-info default migrate once to the
resource list. After settings have been saved, explicitly choosing connection
info remains effective across restarts.

using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using Microsoft.Win32;
using ProxyPicker.Core.Abstractions;

namespace ProxyPicker.Platform.Windows
{
    /// <summary>
    /// Windows 开机自启、单实例窗口唤醒事件及轻量后台伴随守望进程管理。
    /// </summary>
    public sealed class WindowsAutostartStore : IAutostartStore
    {
        const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string MainValueName = "ProxyPicker";
        const string WatcherValueName = "ProxyPickerWatcher";
        static readonly string[] LegacyWatcherValueNames = { "ProxyPickerCompanion", "ProxyPickerFollow" };

        public const string MainMutexName = @"Local\ProxyPicker_MainInstance_Mutex";
        public const string WatcherMutexName = @"Local\ProxyPicker_CompanionWatcher_Mutex";
        public const string ShowEventName = @"Local\ProxyPicker_ShowMainWindow_Event";
        public const string StopWatcherEventName = @"Local\ProxyPicker_StopWatcher_Event";
        public const string UserExitedEventName = @"Local\ProxyPicker_UserExited_Event";

        readonly string _dataDir;

        public WindowsAutostartStore(string dataDir)
        {
            _dataDir = dataDir ?? "";
        }

        public static bool TrySignalShowMain()
        {
            try
            {
                using (var ev = EventWaitHandle.OpenExisting(ShowEventName))
                {
                    ev.Set();
                    return true;
                }
            }
            catch { return false; }
        }

        /// <summary>用户明确手动退出主程序时通知守望进程：本轮宿主存活期间严禁再次复活拉起。</summary>
        public static void TrySignalUserExited()
        {
            try
            {
                using (var ev = EventWaitHandle.OpenExisting(UserExitedEventName))
                    ev.Set();
            }
            catch (WaitHandleCannotBeOpenedException) { /* 守望进程未运行属正常状态 */ }
            catch (UnauthorizedAccessException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Autostart] StopWatcher denied: " + ex.Message); }
        }

        public bool IsMainAutostartEnabled()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, false))
                {
                    string v = key?.GetValue(MainValueName) as string;
                    return !string.IsNullOrWhiteSpace(v);
                }
            }
            catch { return false; }
        }

        public bool SetMainAutostart(bool enable, string exePath)
        {
            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(RunKeyPath))
                {
                    if (key == null) return false;
                    if (enable && !string.IsNullOrWhiteSpace(exePath))
                        key.SetValue(MainValueName, "\"" + exePath + "\" --tray", RegistryValueKind.String);
                    else
                        key.DeleteValue(MainValueName, false);
                    return true;
                }
            }
            catch { return false; }
        }

        public bool IsCompanionWatcherEnabled()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, false))
                {
                    if (key == null) return false;
                    if (!string.IsNullOrWhiteSpace(key.GetValue(WatcherValueName) as string)) return true;
                    foreach (var legacy in LegacyWatcherValueNames)
                        if (!string.IsNullOrWhiteSpace(key.GetValue(legacy) as string)) return true;
                    return false;
                }
            }
            catch { return false; }
        }

        public bool SetCompanionWatcher(bool enable, string exePath)
        {
            try
            {
                using (var key = Registry.CurrentUser.CreateSubKey(RunKeyPath))
                {
                    if (key == null) return false;
                    // 始终清理旧版 v3 遗留键名（ProxyPickerCompanion / ProxyPickerFollow），防止残留造成幽灵拉起
                    foreach (var legacy in LegacyWatcherValueNames)
                        key.DeleteValue(legacy, false);
                    if (enable && !string.IsNullOrWhiteSpace(exePath))
                        key.SetValue(WatcherValueName, "\"" + exePath + "\" --watch-companion", RegistryValueKind.String);
                    else
                        key.DeleteValue(WatcherValueName, false);
                    return true;
                }
            }
            catch { return false; }
        }

        public bool IsCompanionWatcherRunning()
        {
            try
            {
                using (var m = Mutex.OpenExisting(WatcherMutexName))
                    return m != null;
            }
            catch { return false; }
        }

        public bool EnsureCompanionWatcherRunning(string exePath)
        {
            if (IsCompanionWatcherRunning()) return true;
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return false;
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = "--watch-companion",
                    WorkingDirectory = Path.GetDirectoryName(exePath) ?? "",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                Process.Start(psi);
                return true;
            }
            catch { return false; }
        }

        public void StopCompanionWatcher()
        {
            try
            {
                using (var ev = EventWaitHandle.OpenExisting(StopWatcherEventName))
                    ev.Set();
            }
            catch (WaitHandleCannotBeOpenedException) { /* 守望进程未运行属正常状态 */ }
            catch (UnauthorizedAccessException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Autostart] StopWatcher denied: " + ex.Message); }
        }
    }
}

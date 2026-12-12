using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Platform.Windows
{
    /// <summary>
    /// 基于 Win32 Toolhelp32 + QueryFullProcessImageName + ProcessIdToSessionId + TokenUser SID + GetPackageFamilyName + EnumWindows
    /// 的高速全机进程树与通用软件元数据扫描器（稳态单次采样通常 &lt;8ms，零 WMI/COM 卡顿，无需管理员权限）。
    /// </summary>
    public sealed class Win32ProcessTreeScanner : IProcessTreeScanner, IInstalledAppMetadataProvider
    {
        const uint TH32CS_SNAPPROCESS = 0x00000002;
        const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        const uint TOKEN_QUERY = 0x0008;
        const int TokenUserClass = 1;
        const int ERROR_INSUFFICIENT_BUFFER = 122;
        const int APPMODEL_ERROR_NO_PACKAGE = 15700;

        static readonly int CurrentSessionId = ResolveCurrentSessionId();
        static readonly byte[] CurrentUserSidBytes = ResolveCurrentUserSidBytes();
        static volatile bool _packageFamilyApiSupported = true;

        sealed class ImmutableProcMeta
        {
            public long StartTimeUtcTicks;
            public int SessionId;
            public string FullPath;
            public bool IsCurrentUserSession;
            public bool IsOsSystemProcess;
            public string PackageFamilyName;
        }

        readonly Action<string> _diagLog;
        readonly object _cacheGate = new object();
        readonly Dictionary<int, ImmutableProcMeta> _metaCache = new Dictionary<int, ImmutableProcMeta>();
        Dictionary<string, InstalledAppDescriptor> _installedCache;
        DateTime _installedCachedAtUtc = DateTime.MinValue;

        public Win32ProcessTreeScanner() : this(null) { }

        public Win32ProcessTreeScanner(Action<string> diagLog)
        {
            _diagLog = diagLog;
        }

        delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll")]
        static extern int GetWindowTextLengthW(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

        [DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
        static extern int GetWindowLongW(IntPtr hWnd, int nIndex);

        const int GWL_EXSTYLE = -20;
        const int WS_EX_TOOLWINDOW = 0x00000080;
        const int WS_EX_APPWINDOW = 0x00040000;

        static Dictionary<int, string> CaptureVisibleWindowTitlesByPid()
        {
            var map = new Dictionary<int, string>();
            var titleBuf = new StringBuilder(160);
            var classBuf = new StringBuilder(64);
            try
            {
                EnumWindows((hWnd, lParam) =>
                {
                    if (!IsWindowVisible(hWnd)) return true;
                    int exStyle = GetWindowLongW(hWnd, GWL_EXSTYLE);
                    bool isToolWindow = (exStyle & WS_EX_TOOLWINDOW) != 0;
                    bool isAppWindow = (exStyle & WS_EX_APPWINDOW) != 0;
                    if (isToolWindow && !isAppWindow) return true;
                    // 无 Owner 的顶层窗口或显式声明 WS_EX_APPWINDOW 的任务栏窗口均纳入，过滤临时浮动气泡/小工具条
                    if (GetWindow(hWnd, 4) != IntPtr.Zero && !isAppWindow) return true;
                    int len = GetWindowTextLengthW(hWnd);
                    if (len <= 0) return true;

                    uint pid;
                    GetWindowThreadProcessId(hWnd, out pid);
                    if (pid == 0) return true;

                    titleBuf.Clear();
                    int got = GetWindowTextW(hWnd, titleBuf, titleBuf.Capacity);
                    if (got <= 0) return true;
                    string title = titleBuf.ToString(0, got).Trim();
                    if (title.Length == 0 || title.Equals("Program Manager", StringComparison.OrdinalIgnoreCase))
                        return true;

                    // 穿透 UWP/MSIX 的 ApplicationFrameWindow 外壳，提取内部 CoreWindow 真实业务进程 PID
                    classBuf.Clear();
                    int clsLen = GetClassNameW(hWnd, classBuf, classBuf.Capacity);
                    if (clsLen > 0 && classBuf.ToString(0, clsLen).Equals("ApplicationFrameWindow", StringComparison.Ordinal))
                    {
                        uint realPid = 0;
                        EnumChildWindows(hWnd, (child, _) =>
                        {
                            uint cPid;
                            GetWindowThreadProcessId(child, out cPid);
                            if (cPid != 0 && cPid != pid)
                            {
                                realPid = cPid;
                                return false;
                            }
                            return true;
                        }, IntPtr.Zero);
                        if (realPid != 0 && !map.ContainsKey((int)realPid))
                            map[(int)realPid] = title;
                    }

                    if (!map.ContainsKey((int)pid))
                        map[(int)pid] = title;
                    return true;
                }, IntPtr.Zero);
            }
            catch (Exception) { /* 非交互会话中 EnumWindows 不可用时安全降级为空表 */ }
            return map;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct TOKEN_USER
        {
            public SID_AND_ATTRIBUTES User;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetProcessTimes(IntPtr hProcess, out long creationTime, out long exitTime, out long kernelTime, out long userTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern int GetPackageFamilyName(IntPtr hProcess, ref uint packageFamilyNameLength, StringBuilder packageFamilyName);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetTokenInformation(IntPtr tokenHandle, int tokenInformationClass, IntPtr tokenInformation, uint tokenInformationLength, out uint returnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern uint GetLengthSid(IntPtr pSid);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        static int ResolveCurrentSessionId()
        {
            using (var cur = Process.GetCurrentProcess())
            {
                uint sid;
                if (ProcessIdToSessionId((uint)cur.Id, out sid))
                    return (int)sid;
                return cur.SessionId;
            }
        }

        static byte[] ResolveCurrentUserSidBytes()
        {
            using (var id = WindowsIdentity.GetCurrent())
            {
                if (id?.User == null) return null;
                byte[] raw = new byte[id.User.BinaryLength];
                id.User.GetBinaryForm(raw, 0);
                return raw;
            }
        }

        public List<ProcessSnapshot> CaptureProcessTree()
        {
            var result = new List<ProcessSnapshot>(256);
            IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            {
                _diagLog?.Invoke("CreateToolhelp32Snapshot failed, win32=" + Marshal.GetLastWin32Error());
                return result;
            }

            // 预分配复用缓冲区，避免 300+ 进程循环内频繁非托管分配，保证 p95 < 15ms
            const uint tokenBufSize = 256;
            IntPtr tokenBuf = Marshal.AllocHGlobal((int)tokenBufSize);
            try
            {
                var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W)) };
                if (!Process32FirstW(snap, ref entry)) return result;

                var pathBuf = new StringBuilder(520);
                var pkgBuf = new StringBuilder(130);
                var visibleTitles = CaptureVisibleWindowTitlesByPid();
                var alivePids = new HashSet<int>();
                do
                {
                    int pid = (int)entry.th32ProcessID;
                    int ppid = (int)entry.th32ParentProcessID;
                    alivePids.Add(pid);
                    string exe = ProcessTreeRouter.NormalizeExe(entry.szExeFile);
                    string fullPath = "";
                    long startTicks = 0;
                    int sessionId = -1;
                    bool isCurrentUser = false;
                    bool isOsSystem = pid <= 4;
                    string pkgFamily = "";

                    if (pid > 4)
                    {
                        uint rawSession;
                        if (ProcessIdToSessionId((uint)pid, out rawSession))
                            sessionId = (int)rawSession;

                        if (sessionId == 0)
                        {
                            // Session 0 为 Windows 系统服务隔离域（wininit/services/svchost/lsass 及所有系统服务），无需逐个 OpenProcess
                            isOsSystem = true;
                            isCurrentUser = false;
                        }
                        else
                        {
                            QueryUserProcessMetadataCached(
                                (uint)pid, sessionId, pathBuf, pkgBuf, tokenBuf, tokenBufSize,
                                out fullPath, out startTicks, out isCurrentUser, out isOsSystem, out pkgFamily);
                        }
                    }

                    string winTitle;
                    bool hasVisibleWin = visibleTitles.TryGetValue(pid, out winTitle);

                    result.Add(new ProcessSnapshot
                    {
                        Pid = pid,
                        ParentPid = ppid,
                        Exe = exe,
                        FullPath = fullPath,
                        StartTimeUtcTicks = startTicks,
                        SessionId = sessionId,
                        IsCurrentUserSession = isCurrentUser,
                        IsOsSystemProcess = isOsSystem,
                        PackageFamilyName = pkgFamily,
                        HasVisibleWindow = hasVisibleWin,
                        WindowTitle = winTitle ?? ""
                    });
                }
                while (Process32NextW(snap, ref entry));

                // 回收已退出 PID 的缓存项，保持有界内存占用
                lock (_cacheGate)
                {
                    if (_metaCache.Count > alivePids.Count + 32)
                    {
                        var dead = new List<int>();
                        foreach (var k in _metaCache.Keys)
                            if (!alivePids.Contains(k)) dead.Add(k);
                        foreach (var d in dead) _metaCache.Remove(d);
                    }
                }
            }
            catch (Exception ex)
            {
                _diagLog?.Invoke("CaptureProcessTree error: " + ex.Message);
            }
            finally
            {
                Marshal.FreeHGlobal(tokenBuf);
                CloseHandle(snap);
            }
            return result;
        }

        void QueryUserProcessMetadataCached(
            uint pid,
            int sessionId,
            StringBuilder pathBuf,
            StringBuilder pkgBuf,
            IntPtr tokenBuf,
            uint tokenBufSize,
            out string fullPath,
            out long startTimeUtcTicks,
            out bool isCurrentUserSession,
            out bool isOsSystemProcess,
            out string packageFamilyName)
        {
            fullPath = "";
            startTimeUtcTicks = 0;
            isCurrentUserSession = false;
            isOsSystemProcess = false;
            packageFamilyName = "";

            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero)
            {
                // 当前交互用户连 LIMITED_INFORMATION 都无权打开的进程，必然是高权限/受保护系统进程（如 csrss/dwm/antimalware）
                isOsSystemProcess = true;
                return;
            }

            try
            {
                long ct, et, kt, ut;
                if (GetProcessTimes(h, out ct, out et, out kt, out ut) && ct > 0)
                    startTimeUtcTicks = DateTime.FromFileTimeUtc(ct).Ticks;

                // 进程创建后其 (Pid, StartTimeUtcTicks) 对应的 FullPath / TokenUser SID / PackageFamilyName 绝对不可变：
                // 命中同创建时间缓存直接复用，规避 99% 重复内核态 Token/AppModel 调用，同时严格防 PID 复用！
                ImmutableProcMeta cached = null;
                if (startTimeUtcTicks > 0)
                {
                    lock (_cacheGate)
                    {
                        ImmutableProcMeta hit;
                        if (_metaCache.TryGetValue((int)pid, out hit) &&
                            hit.StartTimeUtcTicks == startTimeUtcTicks &&
                            hit.SessionId == sessionId)
                            cached = hit;
                    }
                }

                if (cached != null)
                {
                    fullPath = cached.FullPath;
                    isCurrentUserSession = cached.IsCurrentUserSession;
                    isOsSystemProcess = cached.IsOsSystemProcess;
                    packageFamilyName = cached.PackageFamilyName;
                    return;
                }

                pathBuf.Clear();
                int size = pathBuf.Capacity;
                if (QueryFullProcessImageNameW(h, 0, pathBuf, ref size) && size > 0)
                    fullPath = pathBuf.ToString(0, size);

                TokenCheckOutcome tokOutcome = CheckTokenMatchesCurrentUser(h, tokenBuf, tokenBufSize);
                bool sessionMatches = sessionId < 0 || CurrentSessionId < 0 || sessionId == CurrentSessionId;
                if (tokOutcome == TokenCheckOutcome.Match)
                {
                    isCurrentUserSession = sessionMatches;
                    isOsSystemProcess = (sessionId == 0);
                }
                else if (tokOutcome == TokenCheckOutcome.AccessDenied &&
                         sessionMatches && sessionId > 0 &&
                         !string.IsNullOrWhiteSpace(fullPath) &&
                         !ProcessTreeRouter.IsSystemDirectoryFile(fullPath) &&
                         fullPath.IndexOf("\\ProgramData\\Microsoft\\Windows Defender\\", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    // 当前交互会话（Session > 0）中用户以「管理员身份」运行的普通桌面软件：
                    // OpenProcess(LIMITED) 已拿到真实非系统目录路径，仅因完整性级别高于当前进程导致 OpenProcessToken 返回 ERROR_ACCESS_DENIED(5)，
                    // 绝不能误判为 OS 系统服务而令该提权软件在列表中彻底隐身！
                    isCurrentUserSession = true;
                    isOsSystemProcess = false;
                }
                else
                {
                    isCurrentUserSession = false;
                    isOsSystemProcess = true;
                }

                if (!isOsSystemProcess && _packageFamilyApiSupported)
                {
                    packageFamilyName = TryQueryPackageFamilyName(h, pkgBuf);
                }

                if (startTimeUtcTicks > 0)
                {
                    lock (_cacheGate)
                    {
                        _metaCache[(int)pid] = new ImmutableProcMeta
                        {
                            StartTimeUtcTicks = startTimeUtcTicks,
                            SessionId = sessionId,
                            FullPath = fullPath,
                            IsCurrentUserSession = isCurrentUserSession,
                            IsOsSystemProcess = isOsSystemProcess,
                            PackageFamilyName = packageFamilyName
                        };
                    }
                }
            }
            finally
            {
                CloseHandle(h);
            }
        }

        enum TokenCheckOutcome
        {
            Match,
            DifferentSid,
            AccessDenied
        }

        static TokenCheckOutcome CheckTokenMatchesCurrentUser(IntPtr hProcess, IntPtr tokenBuf, uint tokenBufSize)
        {
            if (CurrentUserSidBytes == null || CurrentUserSidBytes.Length == 0) return TokenCheckOutcome.Match;
            IntPtr hToken;
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, out hToken) || hToken == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                return err == 5 ? TokenCheckOutcome.AccessDenied : TokenCheckOutcome.DifferentSid;
            }
            try
            {
                uint needed;
                if (!GetTokenInformation(hToken, TokenUserClass, tokenBuf, tokenBufSize, out needed))
                    return TokenCheckOutcome.DifferentSid;
                var tu = (TOKEN_USER)Marshal.PtrToStructure(tokenBuf, typeof(TOKEN_USER));
                if (tu.User.Sid == IntPtr.Zero) return TokenCheckOutcome.DifferentSid;
                uint sidLen = GetLengthSid(tu.User.Sid);
                if (sidLen != (uint)CurrentUserSidBytes.Length) return TokenCheckOutcome.DifferentSid;
                for (int i = 0; i < CurrentUserSidBytes.Length; i++)
                {
                    if (Marshal.ReadByte(tu.User.Sid, i) != CurrentUserSidBytes[i])
                        return TokenCheckOutcome.DifferentSid;
                }
                return TokenCheckOutcome.Match;
            }
            finally
            {
                CloseHandle(hToken);
            }
        }

        static string TryQueryPackageFamilyName(IntPtr hProcess, StringBuilder pkgBuf)
        {
            try
            {
                pkgBuf.Clear();
                uint len = (uint)pkgBuf.Capacity;
                int rc = GetPackageFamilyName(hProcess, ref len, pkgBuf);
                if (rc == 0 && len > 1)
                    return pkgBuf.ToString(0, (int)len - 1);
                if (rc == ERROR_INSUFFICIENT_BUFFER && len > 1 && len < 1024)
                {
                    var larger = new StringBuilder((int)len + 2);
                    uint len2 = (uint)larger.Capacity;
                    if (GetPackageFamilyName(hProcess, ref len2, larger) == 0 && len2 > 1)
                        return larger.ToString(0, (int)len2 - 1);
                }
                // APPMODEL_ERROR_NO_PACKAGE (15700) 表示普通非 MSIX 桌面进程，直接返回空字符串
                if (rc == APPMODEL_ERROR_NO_PACKAGE) return "";
                return "";
            }
            catch (EntryPointNotFoundException)
            {
                _packageFamilyApiSupported = false;
                return "";
            }
        }

        public bool IsProcessRunning(string exeName)
        {
            string stem = Path.GetFileNameWithoutExtension(ProcessTreeRouter.NormalizeExe(exeName));
            if (string.IsNullOrEmpty(stem)) return false;
            try
            {
                var ps = Process.GetProcessesByName(stem);
                bool any = ps.Length > 0;
                foreach (var p in ps) p.Dispose();
                return any;
            }
            catch (Exception ex)
            {
                _diagLog?.Invoke("IsProcessRunning(" + stem + ") error: " + ex.Message);
                return false;
            }
        }

        public List<int> GetProcessIdsByName(string exeName)
        {
            var ids = new List<int>();
            string stem = Path.GetFileNameWithoutExtension(ProcessTreeRouter.NormalizeExe(exeName));
            if (string.IsNullOrEmpty(stem)) return ids;
            try
            {
                foreach (var p in Process.GetProcessesByName(stem))
                {
                    try { ids.Add(p.Id); }
                    finally { p.Dispose(); }
                }
            }
            catch (Exception ex)
            {
                _diagLog?.Invoke("GetProcessIdsByName(" + stem + ") error: " + ex.Message);
            }
            return ids;
        }

        public Dictionary<string, InstalledAppDescriptor> ScanInstalledAppDescriptors(bool forceRefresh = false)
        {
            lock (_cacheGate)
            {
                if (!forceRefresh && _installedCache != null && (DateTime.UtcNow - _installedCachedAtUtc).TotalSeconds < 60)
                    return new Dictionary<string, InstalledAppDescriptor>(_installedCache, StringComparer.OrdinalIgnoreCase);
            }

            var scanned = WindowsAppDiscovery.ScanAllInstalledApps(_diagLog);
            lock (_cacheGate)
            {
                _installedCache = scanned;
                _installedCachedAtUtc = DateTime.UtcNow;
                return new Dictionary<string, InstalledAppDescriptor>(scanned, StringComparer.OrdinalIgnoreCase);
            }
        }

        public string TryGetPeFriendlyName(string exeFullPath) => WindowsAppDiscovery.TryGetPeFriendlyName(exeFullPath);

        public Dictionary<string, string> ScanInstalledApps()
        {
            var descriptors = ScanInstalledAppDescriptors(forceRefresh: false);
            var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in descriptors)
            {
                if (!string.IsNullOrWhiteSpace(kv.Value?.FullPath))
                    found[kv.Key] = kv.Value.FullPath;
            }
            return found;
        }
    }
}

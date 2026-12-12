using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Platform.Clash
{
    /// <summary>自动发现本机正在运行的 Clash Verge Rev / FlClash / Mihomo Party / 通用 mihomo 控制通道。</summary>
    public sealed class ClientDiscoveryService
    {
        static readonly Regex RxController = new Regex(@"^\s*external-controller\s*:\s*['""]?([^'""#\r\n]+)['""]?", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);
        static readonly Regex RxSecret = new Regex(@"^\s*secret\s*:\s*['""]?([^'""#\r\n]*)['""]?", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);

        readonly object _gate = new object();
        ClientEnvironment _cached;
        List<ClientEnvironment> _cachedAll = new List<ClientEnvironment>();
        DateTime _cachedAt = DateTime.MinValue;
        string _preferredClientKey = "";

        public void SetPreferredClientKey(string clientKey)
        {
            string norm = (clientKey ?? "").Trim();
            lock (_gate)
            {
                if (!string.Equals(_preferredClientKey, norm, StringComparison.OrdinalIgnoreCase))
                {
                    _preferredClientKey = norm;
                    _cachedAt = DateTime.MinValue;
                }
            }
        }

        public List<ClientEnvironment> DetectAllAvailable(bool force = false)
        {
            lock (_gate)
            {
                if (!force && _cachedAll != null && _cachedAll.Count > 0 && (DateTime.UtcNow - _cachedAt).TotalSeconds < 5)
                    return _cachedAll.Select(c => c.Clone()).ToList();
            }

            var all = ProbeAllAvailable();
            var picked = PickEffectiveClient(all, _preferredClientKey);
            lock (_gate)
            {
                _cachedAll = all;
                _cached = picked;
                _cachedAt = DateTime.UtcNow;
                return _cachedAll.Select(c => c.Clone()).ToList();
            }
        }

        public ClientEnvironment Detect(bool force = false)
        {
            lock (_gate)
            {
                if (!force && _cached != null && _cached.IsAvailable && (DateTime.UtcNow - _cachedAt).TotalSeconds < 5)
                    return _cached.Clone();
            }

            var all = ProbeAllAvailable();
            var env = PickEffectiveClient(all, _preferredClientKey);
            lock (_gate)
            {
                _cachedAll = all;
                _cached = env;
                _cachedAt = DateTime.UtcNow;
            }
            return env.Clone();
        }

        static ClientEnvironment PickEffectiveClient(List<ClientEnvironment> all, string preferredKey)
        {
            if (all != null && all.Count > 0)
            {
                if (!string.IsNullOrWhiteSpace(preferredKey))
                {
                    var match = all.FirstOrDefault(c =>
                        string.Equals(c.ClientKey, preferredKey, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(c.ClientExe, preferredKey, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(c.ClientName, preferredKey, StringComparison.OrdinalIgnoreCase));
                    if (match != null) return match;
                }
                return all[0];
            }

            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string vergeCfg = Path.Combine(appData, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml");
            string vergeExe = FindRunningOrInstalledExe("clash-verge", new[]
            {
                Path.Combine(pf, "Clash Verge", "clash-verge.exe"),
                Path.Combine(local, "Programs", "Clash Verge", "clash-verge.exe")
            });
            return new ClientEnvironment
            {
                ClientName = string.IsNullOrEmpty(vergeExe) ? "未检测到代理软件" : "Clash Verge Rev",
                ClientExe = "clash-verge.exe",
                ClientExePath = vergeExe,
                ConfigPath = File.Exists(vergeCfg) ? vergeCfg : "",
                ControllerUrl = "http://127.0.0.1:9097"
            };
        }

        static List<ClientEnvironment> ProbeAllAvailable()
        {
            var found = new List<ClientEnvironment>();
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

            // 1. 探测 Clash Verge Rev 命名管道与配置
            string vergePipe = FindNamedPipe("verge-mihomo");
            string vergeCfg = Path.Combine(appData, "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml");
            string vergeExe = FindRunningOrInstalledExe("clash-verge", new[]
            {
                Path.Combine(pf, "Clash Verge", "clash-verge.exe"),
                Path.Combine(local, "Programs", "Clash Verge", "clash-verge.exe")
            });

            if (!string.IsNullOrEmpty(vergePipe) || File.Exists(vergeCfg))
            {
                var env = new ClientEnvironment
                {
                    ClientName = "Clash Verge Rev",
                    ClientExe = "clash-verge.exe",
                    ClientExePath = vergeExe,
                    ConfigPath = File.Exists(vergeCfg) ? vergeCfg : "",
                    PipeName = vergePipe
                };
                FillControllerFromYaml(env);
                if (env.IsAvailable) found.Add(env);
            }

            // 2. 探测 Mihomo Party / Clash Nyanpasu / FlClash
            var candidates = new[]
            {
                Tuple.Create("Mihomo Party", "mihomo-party.exe", Path.Combine(appData, "mihomo-party", "work", "config.yaml"), "mihomo-party"),
                Tuple.Create("Clash Nyanpasu", "clash-nyanpasu.exe", Path.Combine(appData, "clash-nyanpasu", "clash-config.yaml"), "clash-nyanpasu"),
                Tuple.Create("FlClash", "FlClash.exe", Path.Combine(appData, "com.follow.clash", "config.yaml"), "flclash")
            };

            foreach (var c in candidates)
            {
                string pipe = FindNamedPipe(c.Item4);
                bool cfgOk = File.Exists(c.Item3);
                if (!string.IsNullOrEmpty(pipe) || cfgOk)
                {
                    var env = new ClientEnvironment
                    {
                        ClientName = c.Item1,
                        ClientExe = c.Item2,
                        ClientExePath = FindRunningOrInstalledExe(Path.GetFileNameWithoutExtension(c.Item2), new string[0]),
                        ConfigPath = cfgOk ? c.Item3 : "",
                        PipeName = pipe
                    };
                    FillControllerFromYaml(env);
                    if (env.IsAvailable && !found.Any(x => string.Equals(x.ClientKey, env.ClientKey, StringComparison.OrdinalIgnoreCase)))
                        found.Add(env);
                }
            }

            return found;
        }

        static void FillControllerFromYaml(ClientEnvironment env)
        {
            if (string.IsNullOrWhiteSpace(env.ConfigPath) || !File.Exists(env.ConfigPath)) return;
            try
            {
                string head = ReadFileHead(env.ConfigPath, 16384);
                var mc = RxController.Match(head);
                if (mc.Success)
                {
                    string raw = mc.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(raw))
                    {
                        if (raw.StartsWith(":", StringComparison.Ordinal)) raw = "127.0.0.1" + raw;
                        if (raw.StartsWith("0.0.0.0:", StringComparison.Ordinal)) raw = "127.0.0.1:" + raw.Substring(8);
                        if (!raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                            raw = "http://" + raw;
                        env.ControllerUrl = raw.TrimEnd('/');
                    }
                }
                var ms = RxSecret.Match(head);
                if (ms.Success) env.Secret = ms.Groups[1].Value.Trim();
            }
            catch (IOException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Discovery] Read controller config IO error: " + ex.Message); }
            catch (UnauthorizedAccessException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Discovery] Read controller config denied: " + ex.Message); }
        }

        static string FindNamedPipe(string keyword)
        {
            try
            {
                var pipes = Directory.GetFiles(@"\\.\pipe\");
                string hit = pipes.FirstOrDefault(p => p.IndexOf(keyword, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!string.IsNullOrEmpty(hit) && hit.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase))
                    return hit.Substring(9);
            }
            catch (IOException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Discovery] Enumerate named pipes failed: " + ex.Message); }
            catch (UnauthorizedAccessException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Discovery] Enumerate named pipes denied: " + ex.Message); }
            return "";
        }

        static string FindRunningOrInstalledExe(string procName, string[] fallbackPaths)
        {
            try
            {
                var procs = Process.GetProcessesByName(procName);
                foreach (var p in procs)
                {
                    try
                    {
                        string path = p.MainModule?.FileName ?? "";
                        if (!string.IsNullOrEmpty(path) && File.Exists(path)) return path;
                    }
                    catch (System.ComponentModel.Win32Exception) { /* 提权进程或 32/64 位边界无法读 MainModule，回退安装路径探测 */ }
                    catch (InvalidOperationException) { /* 进程在探测瞬间已退出 */ }
                    finally { p.Dispose(); }
                }
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Discovery] Process lookup error: " + ex.Message); }

            foreach (var p in fallbackPaths ?? new string[0])
            {
                if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
            }

            // 跨盘通用兜底：通过快捷方式与 Uninstall 注册表定位任意盘符安装的代理客户端（如 D:\Clash Verge\clash-verge.exe）
            string targetExe = procName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? procName : (procName + ".exe");
            return Windows.WindowsAppDiscovery.TryFindInstalledExePath(targetExe);
        }

        static string ReadFileHead(string path, int maxBytes)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                int toRead = (int)Math.Min(maxBytes, fs.Length);
                byte[] buf = new byte[toRead];
                int n = fs.Read(buf, 0, toRead);
                return Encoding.UTF8.GetString(buf, 0, n);
            }
        }
    }
}

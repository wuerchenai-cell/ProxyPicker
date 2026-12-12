using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing
{
    /// <summary>
    /// 进程树归属分析的唯一事实来源（Single Source of Truth）：
    /// 基于 Windows 原生 OS 属性（SessionId / Token User SID / PackageFamilyName / 进程创建时间）构建不可变归属图，
    /// 供规则编译（ProcessTreeRouter）、UI 列表（AppCatalog）与单软件重连统一消费，从结构上杜绝两处口径分裂。
    /// </summary>
    public sealed class ProcessAttributionGraph
    {
        public List<ProcessSnapshot> Processes { get; set; } = new List<ProcessSnapshot>();
        public Dictionary<int, ProcessSnapshot> ByPid { get; set; } = new Dictionary<int, ProcessSnapshot>();
        public Dictionary<int, List<ProcessSnapshot>> ChildrenByPpid { get; set; } = new Dictionary<int, List<ProcessSnapshot>>();
        public Dictionary<int, string> OwnerExeByPid { get; set; } = new Dictionary<int, string>();
        public Dictionary<string, HashSet<string>> OwnersByFullPath { get; set; } = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, HashSet<string>> ExclusiveChildrenByOwnerExe { get; set; } = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<string>> PathsByExe { get; set; } = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> ProcessCountByOwnerExe { get; set; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> ProcessCountByPath { get; set; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> VisibleWindowOwnerExes { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<string>> WindowTitlesByOwnerExe { get; set; } = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>唯一进程归属分析引擎。</summary>
    public static class ProcessAttributionEngine
    {
        /// <summary>
        /// 以 OS 结构化不变量为核心判定某进程是否属于系统/服务隔离边界：
        /// 1) Pid &lt;= 4、Session 0（服务会话）、非当前交互用户 SID、或系统拒绝 LIMITED 查询的受保护系统进程；
        /// 2) 位于系统目录且非中间命令壳的宿主进程（如 explorer.exe / sihost.exe / RuntimeBroker.exe）；
        /// 3) 对未携带 SessionId 的离线测试替身回退到最小会话边界名校验。
        /// </summary>
        public static bool IsOsBoundaryProcess(ProcessSnapshot p)
        {
            if (p == null || p.Pid <= 4) return true;
            if (p.IsOsSystemProcess) return true;
            if (p.SessionId == 0) return true;
            if (!p.IsCurrentUserSession) return true;

            string normExe = ProcessTreeRouter.NormalizeExe(p.Exe);
            if (string.IsNullOrEmpty(normExe)) return true;

            // 中间命令行壳（cmd/powershell/conhost 等）允许穿透查找业务父应用，本身不阻断溯源
            if (ProcessTreeRouter.IsIntermediateShellExe(normExe)) return false;

            if (!string.IsNullOrWhiteSpace(p.FullPath) && ProcessTreeRouter.IsSystemDirectoryFile(p.FullPath))
                return true;

            return ProcessTreeRouter.IsOsSessionBoundaryExe(normExe);
        }

        /// <summary>判定某进程是否运行在独立 MSIX/WindowsApps 专属包内（优先使用 Win32 GetPackageFamilyName，兼容路径回退）。</summary>
        public static bool IsMsixPackagedProcess(ProcessSnapshot p)
        {
            if (p == null) return false;
            if (!string.IsNullOrWhiteSpace(p.PackageFamilyName)) return true;
            string pkgRoot;
            return ProcessTreeRouter.TryExtractWindowsAppsPackageRoot(p.FullPath, out pkgRoot);
        }

        /// <summary>
        /// 构建全机唯一进程归属图：所有进程归属、专属子组件折叠、共享路径冲突均从此图单一导出。
        /// </summary>
        public static ProcessAttributionGraph BuildGraph(
            IList<ProcessSnapshot> liveProcesses,
            IDictionary<string, RouteChannel> explicitChannelByExe = null)
        {
            var graph = new ProcessAttributionGraph();
            var procs = (liveProcesses ?? new List<ProcessSnapshot>()).Where(p => p != null && p.Pid > 0).ToList();
            graph.Processes = procs;

            var explicitMap = explicitChannelByExe ?? new Dictionary<string, RouteChannel>(StringComparer.OrdinalIgnoreCase);

            // 第一遍：建 PID 索引与路径分布
            foreach (var p in procs)
            {
                graph.ByPid[p.Pid] = p;
                string exe = ProcessTreeRouter.NormalizeExe(p.Exe);
                if (!string.IsNullOrEmpty(exe) && !string.IsNullOrWhiteSpace(p.FullPath))
                {
                    List<string> pl;
                    if (!graph.PathsByExe.TryGetValue(exe, out pl))
                    {
                        pl = new List<string>();
                        graph.PathsByExe[exe] = pl;
                    }
                    if (!pl.Any(x => string.Equals(x, p.FullPath, StringComparison.OrdinalIgnoreCase)))
                        pl.Add(p.FullPath);

                    int pc;
                    graph.ProcessCountByPath.TryGetValue(p.FullPath, out pc);
                    graph.ProcessCountByPath[p.FullPath] = pc + 1;
                }
            }

            // 第二遍：带创建时间先后校验建父子边（严格防 PID 复用）
            foreach (var p in procs)
            {
                if (p.ParentPid <= 0 || p.ParentPid == p.Pid) continue;
                ProcessSnapshot parent;
                if (graph.ByPid.TryGetValue(p.ParentPid, out parent) && !ProcessTreeRouter.IsValidParentChild(parent, p))
                    continue;
                List<ProcessSnapshot> ch;
                if (!graph.ChildrenByPpid.TryGetValue(p.ParentPid, out ch))
                {
                    ch = new List<ProcessSnapshot>();
                    graph.ChildrenByPpid[p.ParentPid] = ch;
                }
                ch.Add(p);
            }

            // 第三遍：单源计算每个 PID 的唯一顶层业务归属、共享路径实况表、以及各应用的真正专属后台子组件
            foreach (var p in procs)
            {
                string pExe = ProcessTreeRouter.NormalizeExe(p.Exe);
                string ownerExe = ResolveTopOwnerExe(p, graph.ByPid, explicitMap);
                graph.OwnerExeByPid[p.Pid] = ownerExe;

                if (!string.IsNullOrWhiteSpace(p.FullPath) && !string.IsNullOrEmpty(ownerExe) && !IsOsBoundaryProcess(p))
                {
                    HashSet<string> set;
                    if (!graph.OwnersByFullPath.TryGetValue(p.FullPath, out set))
                    {
                        set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        graph.OwnersByFullPath[p.FullPath] = set;
                    }
                    set.Add(ownerExe);
                }

                if (!string.IsNullOrEmpty(ownerExe) && !IsOsBoundaryProcess(p))
                {
                    int cnt;
                    graph.ProcessCountByOwnerExe.TryGetValue(ownerExe, out cnt);
                    graph.ProcessCountByOwnerExe[ownerExe] = cnt + 1;

                    if (p.HasVisibleWindow)
                    {
                        graph.VisibleWindowOwnerExes.Add(ownerExe);
                        if (!string.IsNullOrWhiteSpace(p.WindowTitle))
                        {
                            List<string> titles;
                            if (!graph.WindowTitlesByOwnerExe.TryGetValue(ownerExe, out titles))
                            {
                                titles = new List<string>();
                                graph.WindowTitlesByOwnerExe[ownerExe] = titles;
                            }
                            if (!titles.Contains(p.WindowTitle, StringComparer.OrdinalIgnoreCase))
                                titles.Add(p.WindowTitle);
                        }
                    }
                }

                // 专属后台子组件准入（规则与 UI 100% 同源）：排除 OS 边界、中间终端壳、全局共享运行时、受保护代理载体
                bool isExclusiveChild = !string.IsNullOrEmpty(ownerExe)
                    && !string.IsNullOrEmpty(pExe)
                    && !ownerExe.Equals(pExe, StringComparison.OrdinalIgnoreCase)
                    && !IsOsBoundaryProcess(p)
                    && !ProcessTreeRouter.IsSharedShellOrBoundaryExe(pExe)
                    && (!ProcessTreeRouter.IsGlobalSharedRuntimePath(p.FullPath) || IsMsixPackagedProcess(p))
                    && !AppCatalog.IsProtectedCarrierExe(pExe);

                if (isExclusiveChild)
                {
                    HashSet<string> kids;
                    if (!graph.ExclusiveChildrenByOwnerExe.TryGetValue(ownerExe, out kids))
                    {
                        kids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        graph.ExclusiveChildrenByOwnerExe[ownerExe] = kids;
                    }
                    kids.Add(pExe);
                }
            }

            return graph;
        }

        /// <summary>
        /// 唯一祖先溯源算法：严格验证父子启动时间戳，在 OS 边界进程（Session 0 / 非当前用户 / 系统宿主）立刻停步，
        /// 仅穿透命令行中间壳（cmd/powershell/conhost），向上定位真正的用户主应用。
        /// </summary>
        public static string ResolveTopOwnerExe(
            ProcessSnapshot p,
            Dictionary<int, ProcessSnapshot> byPid,
            IDictionary<string, RouteChannel> explicitChannelByExe)
        {
            if (p == null) return "";
            string curOwner = ProcessTreeRouter.NormalizeExe(p.Exe);
            ProcessSnapshot childRef = p;
            int curPid = p.ParentPid;
            int depth = 0;

            while (curPid > 0 && depth++ < 10 && byPid.TryGetValue(curPid, out var par))
            {
                if (!ProcessTreeRouter.IsValidParentChild(par, childRef)) break;
                string parExe = ProcessTreeRouter.NormalizeExe(par.Exe);
                if (string.IsNullOrEmpty(parExe)) break;

                // 第一优先：OS 原生结构化边界（Session 0 / 非当前用户 SID / 系统宿主目录）立刻停步！
                bool explicitConfigured = explicitChannelByExe != null && explicitChannelByExe.ContainsKey(parExe);
                if (!explicitConfigured && IsOsBoundaryProcess(par))
                    break;

                if (ProcessTreeRouter.IsIntermediateShellExe(parExe))
                {
                    childRef = par;
                    curPid = par.ParentPid;
                    continue;
                }

                if (explicitConfigured || IsMsixPackagedProcess(par) || !ProcessTreeRouter.IsGlobalSharedRuntimePath(par.FullPath))
                    curOwner = parExe;

                childRef = par;
                curPid = par.ParentPid;
            }
            return curOwner;
        }
    }
}

using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using ProxyPicker.Core;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Storage;
using ProxyPicker.Host.Services;

namespace ProxyPicker.Host.Bridge;

/// <summary>
/// ProxyPicker 7.0 WebView2 双向异步 JSON-RPC 桥接器：
/// - 完整支持请求级 CancellationToken 取消 ({ type: "cancel", id })；
/// - 统一透传 V7Coordinator 全部多来源、线路、软件、工作区、连接、服务、迁移与脱敏诊断能力。
/// </summary>
public sealed class HostRpcBridge
{
    private static readonly JsonSerializerOptions JsonOpt = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly Window _window;
    private readonly V7Coordinator _coordinator;
    private readonly Action<string> _applyTheme;
    private readonly Action _toggleMiniMonitor;
    private readonly Action _exitApp;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _inflight = new();
    private CoreWebView2? _webView;

    public HostRpcBridge(
        Window window,
        V7Coordinator coordinator,
        Action<string> applyTheme,
        Action toggleMiniMonitor,
        Action exitApp)
    {
        _window = window;
        _coordinator = coordinator;
        _applyTheme = applyTheme;
        _toggleMiniMonitor = toggleMiniMonitor;
        _exitApp = exitApp;
    }

    public void Attach(CoreWebView2 webView)
    {
        _webView = webView;
        _webView.WebMessageReceived += OnWebMessageReceived;
        _coordinator.TrafficUpdated += (up, down) => PushEvent("traffic", new { up, down });
        _coordinator.LogReceived += log => PushEvent("log", log);
    }

    public void PushEvent(string eventName, object payload)
    {
        var wv = _webView;
        if (wv == null) return;
        var json = JsonSerializer.Serialize(new { type = "event", @event = eventName, data = payload }, JsonOpt);
        _ = _window.Dispatcher.BeginInvoke(() =>
        {
            try { wv.PostWebMessageAsJson(json); } catch { }
        });
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        string id = "";
        CancellationTokenSource? callCts = null;
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;

            if (root.TryGetProperty("type", out var tEl) && string.Equals(tEl.GetString(), "cancel", StringComparison.OrdinalIgnoreCase))
            {
                var cid = root.TryGetProperty("id", out var cidEl) ? (cidEl.GetString() ?? "") : "";
                if (_inflight.TryGetValue(cid, out var existing))
                    try { existing.Cancel(); } catch { }
                return;
            }

            id = root.TryGetProperty("id", out var idEl) ? (idEl.GetString() ?? "") : "";
            var method = root.TryGetProperty("method", out var mEl) ? (mEl.GetString() ?? "") : "";
            var hasParams = root.TryGetProperty("params", out var pEl);

            callCts = new CancellationTokenSource();
            if (!string.IsNullOrEmpty(id)) _inflight[id] = callCts;

            object? result = await DispatchAsync(method, hasParams ? pEl : default, callCts.Token).ConfigureAwait(false);
            SendResponse(id, ok: true, data: result, error: null);
        }
        catch (OperationCanceledException)
        {
            SendResponse(id, ok: false, data: null, error: "请求已取消或超时");
        }
        catch (Exception ex)
        {
            SendResponse(id, ok: false, data: null, error: SecretRedactor.RedactText(ex.Message));
        }
        finally
        {
            if (!string.IsNullOrEmpty(id)) _inflight.TryRemove(id, out _);
            callCts?.Dispose();
        }
    }

    private async Task<object?> DispatchAsync(string method, JsonElement p, CancellationToken ct)
    {
        switch (method)
        {
            // ---- 统一连接状态与控制 ----
            case "status.get":
                return await _coordinator.GetStatusSnapshotAsync(ct).ConfigureAwait(false);

            case "connect.start":
            {
                TakeoverMode? mode = null;
                if (TryGetString(p, "mode", out var ms) && Enum.TryParse<TakeoverMode>(ms, true, out var parsed))
                    mode = parsed;
                return await _coordinator.ConnectAsync(mode, ct).ConfigureAwait(false);
            }

            case "connect.cancel":
                _coordinator.CancelPendingConnect();
                return OperationResult.Success("已发送取消请求");

            case "connect.stop":
                return await _coordinator.DisconnectAsync(ct).ConfigureAwait(false);

            case "connect.pauseNormal":
                return await _coordinator.PauseNormalRoutesAsync(GetInt(p, "minutes", 15), ct).ConfigureAwait(false);

            case "connect.resumeNormal":
                return await _coordinator.ResumeNormalRoutesAsync(ct).ConfigureAwait(false);

            case "service.install":
                // 部署至独立受控目录 %ProgramData%\ProxyPicker\Service\，绝不锁定便携运行目录！
                return _coordinator.ServiceClient.InstallServiceWithUserConsent(AppContext.BaseDirectory);

            case "service.detail":
                return _coordinator.ServiceClient.QueryServiceRuntimeDetail();

            case "service.uninstall":
                await _coordinator.DisconnectAsync(ct).ConfigureAwait(false);
                return _coordinator.ServiceClient.UninstallServiceWithUserConsent();

            case "lease.retryRestore":
                return _coordinator.SystemProxy.Disable();

            // ---- 多来源管理 ----
            case "sources.list":
                return _coordinator.GetSources();

            case "sources.addUrl":
            {
                var url = GetString(p, "url");
                var name = GetString(p, "name");
                var ua = GetString(p, "userAgent");
                var dlMode = Enum.TryParse<SubscriptionDownloadMode>(GetString(p, "downloadMode"), true, out var dm) ? dm : SubscriptionDownloadMode.Auto;
                int autoH = GetInt(p, "autoUpdateHours", 0);
                RoutePurpose? purpose = TryGetString(p, "purpose", out var ps) && Enum.TryParse<RoutePurpose>(ps, true, out var rp) ? rp : null;
                return await _coordinator.AddSourceFromUrlAsync(url, name, dlMode, ua, autoH, purpose, ct).ConfigureAwait(false);
            }

            case "sources.addText":
            {
                var name = GetString(p, "name");
                var text = GetString(p, "text");
                RoutePurpose? purpose = TryGetString(p, "purpose", out var ps) && Enum.TryParse<RoutePurpose>(ps, true, out var rp) ? rp : null;
                return await _coordinator.AddSourceFromTextAsync(name, text, SourceKind.LocalYamlFile, purpose, ct).ConfigureAwait(false);
            }

            case "sources.importClipboard":
            {
                string clip = "";
                await _window.Dispatcher.InvokeAsync(() => { try { if (System.Windows.Clipboard.ContainsText()) clip = System.Windows.Clipboard.GetText(); } catch { } });
                if (string.IsNullOrWhiteSpace(clip)) return OperationResult.Fail("剪贴板为空");
                var trimmed = clip.Trim();
                if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    return await _coordinator.AddSourceFromUrlAsync(trimmed, "", SubscriptionDownloadMode.Auto, "", 0, null, ct).ConfigureAwait(false);
                return await _coordinator.AddSourceFromTextAsync("剪贴板来源", trimmed, SourceKind.ShareLinks, null, ct).ConfigureAwait(false);
            }

            case "sources.importFile":
            {
                string? filePath = null;
                await _window.Dispatcher.InvokeAsync(() =>
                {
                    var dlg = new Microsoft.Win32.OpenFileDialog { Title = "选择订阅 YAML 或分享文本", Filter = "配置文件|*.yaml;*.yml;*.txt;*.conf|所有文件|*.*" };
                    if (dlg.ShowDialog(_window) == true) filePath = dlg.FileName;
                });
                if (string.IsNullOrEmpty(filePath)) return OperationResult.Fail("已取消选择");
                var content = await File.ReadAllTextAsync(filePath, ct).ConfigureAwait(false);
                return await _coordinator.AddSourceFromTextAsync(Path.GetFileNameWithoutExtension(filePath), content, SourceKind.LocalYamlFile, null, ct).ConfigureAwait(false);
            }

            case "sources.addStatic":
            {
                var name = GetString(p, "name");
                var region = GetString(p, "region");
                var createRoute = GetBool(p, "createRoute", true);
                var fhMode = Enum.TryParse<FrontHopMode>(GetString(p, "frontHopMode"), true, out var fhm) ? fhm : FrontHopMode.Direct;
                var fhNode = GetString(p, "frontHopNodeId");
                var spec = new StaticLandingSpec
                {
                    Protocol = GetString(p, "protocol"),
                    Server = GetString(p, "server"),
                    Port = GetInt(p, "port", 1080),
                    Username = GetString(p, "username"),
                    PlainPasswordInput = TryGetString(p, "plainPasswordInput", out var pw) ? pw : null,
                    AllowUdp = GetBool(p, "allowUdp", false),
                    ExpectedExitIp = GetString(p, "expectedExitIp"),
                    SupplierLabel = GetString(p, "supplierLabel")
                };
                return await _coordinator.AddStaticChannelSourceAsync(name, spec, region, createRoute, fhMode, fhNode, ct).ConfigureAwait(false);
            }

            case "sources.refresh":
                return await _coordinator.RefreshSourceAsync(GetString(p, "id"), ct).ConfigureAwait(false);

            case "sources.delete":
                return await _coordinator.DeleteSourceAsync(GetString(p, "id"), ct).ConfigureAwait(false);

            case "sources.rename":
                return await _coordinator.RenameSourceAsync(
                    GetString(p, "id"),
                    GetString(p, "name"),
                    p.TryGetProperty("isBaseRuleSource", out var bEl) && bEl.ValueKind is JsonValueKind.True or JsonValueKind.False ? bEl.GetBoolean() : null,
                    p.TryGetProperty("autoUpdateHours", out var hEl) && hEl.ValueKind == JsonValueKind.Number ? hEl.GetInt32() : null,
                    ct).ConfigureAwait(false);

            case "sources.getRawYaml":
                return new { yaml = _coordinator.GetSourceRawYaml(GetString(p, "id")) };

            case "sources.saveRawYaml":
                return await _coordinator.SaveSourceRawYamlAsync(GetString(p, "id"), GetString(p, "yaml"), ct).ConfigureAwait(false);

            // ---- 线路管理与自动换线 ----
            case "routes.list":
                return _coordinator.GetRoutes();

            case "routes.save":
            {
                var route = JsonSerializer.Deserialize<RouteProfile>(p.GetRawText(), JsonOpt);
                if (route == null) return OperationResult.Fail("无效的线路参数");
                return await _coordinator.SaveRouteAsync(route, ct).ConfigureAwait(false);
            }

            case "routes.delete":
                return await _coordinator.DeleteRouteAsync(GetString(p, "id"), ct).ConfigureAwait(false);

            case "routes.previewImpact":
                return _coordinator.PreviewRouteChangeImpact(GetString(p, "id"), GetString(p, "summary"));

            case "routes.selectNode":
                return await _coordinator.SelectRouteNodeAsync(
                    GetString(p, "routeId"),
                    GetString(p, "nodeId"),
                    lockManual: GetBool(p, "lockManual", false),
                    lockMinutes: p.TryGetProperty("lockMinutes", out var lm) && lm.ValueKind == JsonValueKind.Number ? lm.GetInt32() : null,
                    ct: ct).ConfigureAwait(false);

            case "routes.undoSwitch":
                return await _coordinator.UndoLastRouteSwitchAsync(GetString(p, "routeId"), ct).ConfigureAwait(false);

            case "routes.probeExit":
                return await _coordinator.ProbeRouteExitAsync(GetString(p, "routeId"), ct).ConfigureAwait(false);

            case "routes.acceptNewExit":
                return await _coordinator.AcceptNewFixedExitIpAsync(GetString(p, "routeId"), ct).ConfigureAwait(false);

            case "routes.measureDelay":
                return await _coordinator.MeasureRouteNodesDelayAsync(
                    GetString(p, "routeId"),
                    TryGetString(p, "nodeId", out var nid) ? nid : null,
                    ct).ConfigureAwait(false);

            // ---- 软件目录与绑定 ----
            case "apps.catalog":
                return await _coordinator.GetSoftwareCatalogAsync(
                    TryGetString(p, "query", out var q) ? q : null,
                    GetBool(p, "forceRefresh", false),
                    ct).ConfigureAwait(false);

            case "apps.list":
                return await _coordinator.GetAppBindingsAsync(GetBool(p, "includeHidden", false), ct).ConfigureAwait(false);

            case "apps.addFromPath":
            {
                var dur = Enum.TryParse<BindingDuration>(GetString(p, "duration"), true, out var bd) ? bd : BindingDuration.Permanent;
                return await _coordinator.AddOrUpdateAppBindingFromPathAsync(
                    GetString(p, "path"),
                    TryGetString(p, "displayName", out var dn) ? dn : null,
                    GetString(p, "routeId"),
                    dur,
                    GetString(p, "catalogSource"),
                    ct).ConfigureAwait(false);
            }

            case "apps.browseFile":
            {
                string? exe = null;
                await _window.Dispatcher.InvokeAsync(() =>
                {
                    var dlg = new Microsoft.Win32.OpenFileDialog { Title = "选择软件程序或快捷方式", Filter = "应用程序或快捷方式|*.exe;*.lnk|所有文件|*.*" };
                    if (dlg.ShowDialog(_window) == true) exe = dlg.FileName;
                });
                if (string.IsNullOrEmpty(exe)) return null;
                var resolved = exe.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)
                    ? Core.Apps.SoftwareIdentityService.TryResolveShortcutTargetNoLaunch(exe)
                    : exe;
                if (string.IsNullOrEmpty(resolved)) resolved = exe;
                return new { path = resolved, displayName = Path.GetFileNameWithoutExtension(exe) };
            }

            case "apps.pickFromScreen":
            {
                var pid = await WindowPickerOverlay.PickWindowProcessIdAsync(_window).ConfigureAwait(false);
                if (!pid.HasValue || pid.Value <= 0) return null;
                try
                {
                    using var proc = Process.GetProcessById(pid.Value);
                    var fullPath = "";
                    try { fullPath = proc.MainModule?.FileName ?? ""; } catch { }
                    if (string.IsNullOrWhiteSpace(fullPath))
                        return new { path = "", displayName = proc.ProcessName, accessDenied = true };
                    return new
                    {
                        path = fullPath,
                        displayName = Path.GetFileNameWithoutExtension(fullPath),
                        exeName = Path.GetFileName(fullPath),
                        accessDenied = false
                    };
                }
                catch { return null; }
            }

            case "apps.openLocation":
            {
                var fp = GetString(p, "path");
                if (!string.IsNullOrWhiteSpace(fp) && File.Exists(fp))
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{fp}\"") { UseShellExecute = true });
                    return OperationResult.Success("已打开程序所在文件夹");
                }
                return OperationResult.Fail("未找到该程序文件位置");
            }

            case "apps.updateRoute":
            {
                BindingDuration? dur = TryGetString(p, "duration", out var ds) && Enum.TryParse<BindingDuration>(ds, true, out var bd) ? bd : null;
                return await _coordinator.UpdateAppRouteAsync(GetString(p, "appId"), GetString(p, "routeId"), dur, ct).ConfigureAwait(false);
            }

            case "apps.resolvePendingMember":
                return await _coordinator.ResolvePendingMemberAsync(GetString(p, "appId"), GetString(p, "memberPath"), GetBool(p, "accept", false), ct).ConfigureAwait(false);

            case "apps.setFavorite":
                return await _coordinator.SetAppFavoriteAsync(GetString(p, "appId"), GetBool(p, "favorite", false), ct).ConfigureAwait(false);

            case "apps.setHidden":
                return await _coordinator.SetAppHiddenAsync(GetString(p, "appId"), GetBool(p, "hidden", false), ct).ConfigureAwait(false);

            case "apps.restoreHidden":
                return await _coordinator.RestoreAllHiddenAppsAsync(ct).ConfigureAwait(false);

            case "apps.setSort":
            {
                var ids = p.TryGetProperty("orderedIds", out var arr) && arr.ValueKind == JsonValueKind.Array
                    ? arr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : null;
                return await _coordinator.SetAppSortModeAsync(GetString(p, "mode"), ids, ct).ConfigureAwait(false);
            }

            case "apps.onlyProxyThis":
                return await _coordinator.OnlyProxyThisAppAsync(GetString(p, "appId"), ct).ConfigureAwait(false);

            case "apps.restoreOnlyProxy":
                return await _coordinator.RestoreOnlyProxySnapshotAsync(ct).ConfigureAwait(false);

            case "apps.hasOnlyProxySnapshot":
                return new { hasSnapshot = _coordinator.HasOnlyProxySnapshot() };

            // ---- 工作区 ----
            case "workspaces.list":
                return _coordinator.GetWorkspaces();

            case "workspaces.save":
            {
                var ws = JsonSerializer.Deserialize<WorkspaceProfile>(p.GetRawText(), JsonOpt);
                if (ws == null) return OperationResult.Fail("无效的工作区参数");
                return await _coordinator.SaveWorkspaceAsync(ws, ct).ConfigureAwait(false);
            }

            case "workspaces.apply":
                return await _coordinator.ApplyWorkspaceAsync(GetString(p, "id"), GetBool(p, "launchApps", false), ct).ConfigureAwait(false);

            case "workspaces.delete":
                return await _coordinator.DeleteWorkspaceAsync(GetString(p, "id"), ct).ConfigureAwait(false);

            // ---- 活动、连接、规则与日志 ----
            case "activities.list":
                return _coordinator.GetActivities();

            case "connections.list":
            {
                var (up, down, conns) = await _coordinator.GetConnectionsAsync(ct).ConfigureAwait(false);
                return new { uploadTotal = up, downloadTotal = down, connections = conns };
            }

            case "connections.closeSelected":
            {
                var ids = p.TryGetProperty("ids", out var arr) && arr.ValueKind == JsonValueKind.Array
                    ? arr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : new List<string>();
                return await _coordinator.CloseSelectedConnectionsAsync(ids, ct).ConfigureAwait(false);
            }

            case "rules.effective":
                return _coordinator.GetEffectiveRules();

            case "logs.list":
                return _coordinator.GetRecentLogs();

            // ---- 设置、外观、悬浮窗、迁移与诊断 ----
            case "prefs.get":
                return _coordinator.GetPreferences();

            case "prefs.save":
            {
                var next = JsonSerializer.Deserialize<V7Preferences>(p.GetRawText(), JsonOpt);
                if (next == null) return OperationResult.Fail("无效的设置参数");
                var res = await _coordinator.UpdatePreferencesAsync(next, ct).ConfigureAwait(false);
                if (res.Ok) _ = _window.Dispatcher.BeginInvoke(() => _applyTheme(next.Theme));
                return res;
            }

            case "prefs.setTheme":
            {
                var theme = GetString(p, "theme");
                var res = await _coordinator.SetThemeAsync(theme, ct).ConfigureAwait(false);
                if (res.Ok) _ = _window.Dispatcher.BeginInvoke(() => _applyTheme(theme));
                return res;
            }

            case "prefs.setPrivacyMask":
                return await _coordinator.SetPrivacyMaskAsync(GetBool(p, "maskIp", true), ct).ConfigureAwait(false);

            case "ui.toggleMiniMonitor":
                _ = _window.Dispatcher.BeginInvoke(_toggleMiniMonitor);
                return OperationResult.Success("已切换悬浮监控小窗");

            case "migration.preview61":
                return _coordinator.PreviewLegacy61Migration();

            case "migration.execute61":
                return await _coordinator.ExecuteLegacy61MigrationAsync(ct).ConfigureAwait(false);

            case "migration.hasPreviousSaved":
                return new { hasSnapshot = _coordinator.HasPreviousSavedSnapshot() };

            case "migration.restorePreviousSaved":
                return await _coordinator.RestorePreviousSavedAsync(ct).ConfigureAwait(false);

            case "diag.exportSanitized":
            {
                var json = _coordinator.ExportSanitizedDiagnosticJson();
                string? savePath = null;
                await _window.Dispatcher.InvokeAsync(() =>
                {
                    var dlg = new Microsoft.Win32.SaveFileDialog { Title = "导出脱敏诊断报告（不含订阅地址与凭据）", FileName = $"ProxyPicker8-Diagnostic-{DateTime.Now:yyyyMMdd-HHmm}.json", Filter = "JSON 文件|*.json" };
                    if (dlg.ShowDialog(_window) == true) savePath = dlg.FileName;
                });
                if (string.IsNullOrEmpty(savePath)) return OperationResult.Fail("已取消导出");
                await File.WriteAllTextAsync(savePath, json, ct).ConfigureAwait(false);
                return OperationResult.Success($"已导出脱敏诊断报告：{savePath}");
            }

            case "diag.exportMigrationBundle":
            {
                var pass = GetString(p, "passphrase");
                var includePwd = GetBool(p, "includeStaticPasswords", true);
                var bytes = _coordinator.ExportEncryptedMigrationBundle(pass, includePwd);
                string? savePath = null;
                await _window.Dispatcher.InvokeAsync(() =>
                {
                    var dlg = new Microsoft.Win32.SaveFileDialog { Title = "导出加密完整迁移包", FileName = $"ProxyPicker8-Migration-{DateTime.Now:yyyyMMdd-HHmm}.pp8bak", Filter = "ProxyPicker 8 加密迁移包|*.pp8bak" };
                    if (dlg.ShowDialog(_window) == true) savePath = dlg.FileName;
                });
                if (string.IsNullOrEmpty(savePath)) return OperationResult.Fail("已取消导出");
                await File.WriteAllBytesAsync(savePath, bytes, ct).ConfigureAwait(false);
                return OperationResult.Success($"已导出加密迁移包：{savePath}");
            }

            case "diag.importMigrationBundle":
            {
                var pass = GetString(p, "passphrase");
                string? filePath = null;
                await _window.Dispatcher.InvokeAsync(() =>
                {
                    var dlg = new Microsoft.Win32.OpenFileDialog { Title = "选择 ProxyPicker 加密迁移包", Filter = "ProxyPicker 加密迁移包|*.pp8bak;*.pp7bak|所有文件|*.*" };
                    if (dlg.ShowDialog(_window) == true) filePath = dlg.FileName;
                });
                if (string.IsNullOrEmpty(filePath)) return OperationResult.Fail("已取消导入");
                var bytes = await File.ReadAllBytesAsync(filePath, ct).ConfigureAwait(false);
                return await _coordinator.ImportEncryptedMigrationBundleAsync(bytes, pass, ct).ConfigureAwait(false);
            }

            case "settings.openDataDir":
                Process.Start(new ProcessStartInfo("explorer.exe", _coordinator.BaseStore.DataDir) { UseShellExecute = true });
                return OperationResult.Success("已打开数据目录");

            case "clipboard.copy":
            {
                var text = GetString(p, "text");
                await _window.Dispatcher.InvokeAsync(() => { try { System.Windows.Clipboard.SetText(text); } catch { } });
                return OperationResult.Success("已复制");
            }

            // ---- 8.0 自由多订阅每软件分流、批量分配、模式与冲突解决 ----
            case "apps.assignSource":
            {
                var regMode = Enum.TryParse<RegionConstraintMode>(GetString(p, "regionMode"), true, out var rm) ? rm : RegionConstraintMode.Any;
                var swMode = Enum.TryParse<AutoSwitchMode>(GetString(p, "switchMode"), true, out var sm) ? sm : AutoSwitchMode.FaultOnly;
                var regions = p.TryGetProperty("allowedRegions", out var ra) && ra.ValueKind == JsonValueKind.Array
                    ? ra.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : null;
                return await _coordinator.AssignAppToSourceAsync(
                    GetString(p, "path"),
                    TryGetString(p, "displayName", out var dn) ? dn : null,
                    TryGetString(p, "sourceId", out var sid) ? sid : null,
                    TryGetString(p, "aumid", out var am) ? am : null,
                    regMode, regions, swMode,
                    TryGetString(p, "pinnedNodeId", out var pnid) ? pnid : null,
                    GetBool(p, "protectFromGlobal", false),
                    GetString(p, "catalogSource"),
                    ct).ConfigureAwait(false);
            }

            case "apps.updatePolicy":
            {
                var regMode = Enum.TryParse<RegionConstraintMode>(GetString(p, "regionMode"), true, out var rm) ? rm : RegionConstraintMode.Any;
                var swMode = Enum.TryParse<AutoSwitchMode>(GetString(p, "switchMode"), true, out var sm) ? sm : AutoSwitchMode.FaultOnly;
                var poolMode = Enum.TryParse<CandidatePoolMode>(GetString(p, "poolMode"), true, out var pm) ? pm : CandidatePoolMode.AllAllowed;
                var fhMode = Enum.TryParse<FrontHopMode>(GetString(p, "frontHopMode"), true, out var fhm) ? fhm : FrontHopMode.Direct;
                var regions = p.TryGetProperty("allowedRegions", out var ra) && ra.ValueKind == JsonValueKind.Array
                    ? ra.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : null;
                var candidates = p.TryGetProperty("candidateNodeIds", out var ca) && ca.ValueKind == JsonValueKind.Array
                    ? ca.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : null;
                double baseline = p.TryGetProperty("baselineMBps", out var baseEl) && baseEl.ValueKind == JsonValueKind.Number ? baseEl.GetDouble() : 8.0;
                double budget = p.TryGetProperty("dailyProbeBudgetMiB", out var budEl) && budEl.ValueKind == JsonValueKind.Number ? budEl.GetDouble() : 10.0;
                return await _coordinator.UpdateAppFreePolicyAsync(
                    GetString(p, "appId"),
                    TryGetString(p, "sourceId", out var sid) ? sid : null,
                    GetBool(p, "directOverride", false),
                    regMode, regions, swMode,
                    TryGetString(p, "pinnedNodeId", out var pnid) ? pnid : null,
                    poolMode, candidates,
                    GetBool(p, "protectFromGlobal", false),
                    GetBool(p, "isFixedExit", false),
                    TryGetString(p, "expectedExitIp", out var eip) ? eip : null,
                    GetBool(p, "allowUdp", true),
                    fhMode,
                    TryGetString(p, "frontHopNodeId", out var fhn) ? fhn : null,
                    GetBool(p, "followAppAutoConnect", false),
                    GetBool(p, "followAppAutoDisconnect", false),
                    baseline,
                    GetBool(p, "allowActiveProbe", false),
                    budget,
                    ct).ConfigureAwait(false);
            }

            case "apps.bulkAssign":
            {
                var ids = p.TryGetProperty("appIds", out var arr) && arr.ValueKind == JsonValueKind.Array
                    ? arr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : new List<string>();
                return await _coordinator.BulkAssignAppsToSourceAsync(ids, TryGetString(p, "sourceId", out var sid) ? sid : null, ct).ConfigureAwait(false);
            }

            case "apps.remove":
                return await _coordinator.RemoveAppBindingAsync(GetString(p, "appId"), ct).ConfigureAwait(false);

            case "apps.resolveConflict":
            {
                var ids = p.TryGetProperty("conflictingBindingIds", out var arr) && arr.ValueKind == JsonValueKind.Array
                    ? arr.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList()
                    : new List<string>();
                return await _coordinator.ResolveDuplicateConflictAsync(GetString(p, "keepBindingId"), ids, ct).ConfigureAwait(false);
            }

            case "apps.createShortcut":
            {
                var appId = GetString(p, "appId");
                var appName = GetString(p, "appName");
                string? savePath = null;
                await _window.Dispatcher.InvokeAsync(() =>
                {
                    var dlg = new Microsoft.Win32.SaveFileDialog
                    {
                        Title = "保存联动启动快捷方式",
                        FileName = string.IsNullOrWhiteSpace(appName) ? "ProxyPicker联动启动.lnk" : $"{appName} (ProxyPicker).lnk",
                        Filter = "Windows 快捷方式|*.lnk"
                    };
                    if (dlg.ShowDialog(_window) == true) savePath = dlg.FileName;
                });
                if (string.IsNullOrEmpty(savePath)) return OperationResult.Fail("已取消保存");
                var hostExe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "ProxyPicker.exe");
                return _coordinator.CreateAppLaunchShortcut(appId, savePath, hostExe);
            }

            case "scope.setMode":
            {
                var mode = Enum.TryParse<ScopeMode>(GetString(p, "mode"), true, out var sm) ? sm : ScopeMode.SelectedAppsOnly;
                return await _coordinator.SetScopeModeAndTargetAsync(
                    mode,
                    TryGetString(p, "defaultRemainingSourceId", out var drs) ? drs : null,
                    TryGetString(p, "baseRuleSourceId", out var brs) ? brs : null,
                    TryGetString(p, "globalProxySourceId", out var gps) ? gps : null,
                    ct).ConfigureAwait(false);
            }

            case "metrics.channelSeries":
                return _coordinator.GetChannelTimeSeries(GetInt(p, "maxPoints", 90));

            // ---- 8.1 一键诊断、单软件刷新旧连接、最快节点择优与残留死代理清理 ----
            case "apps.diagnose":
                return await _coordinator.DiagnoseAppConnectivityAsync(
                    GetString(p, "appId"),
                    GetBool(p, "includeExitProbe", false),
                    ct).ConfigureAwait(false);

            case "apps.closeStaleConnections":
                return await _coordinator.CloseAppStaleConnectionsAsync(
                    GetString(p, "appId"),
                    GetBool(p, "onlyDirectOrMixed", false),
                    ct).ConfigureAwait(false);

            case "routes.switchFastest":
                return await _coordinator.SwitchRouteToFastestHealthyNodeAsync(
                    GetString(p, "routeId"),
                    ct).ConfigureAwait(false);

            case "network.clearStaleExternalProxy":
                return await _coordinator.ClearStaleExternalSystemProxyAsync(ct).ConfigureAwait(false);

            case "app.exit":
                _ = _window.Dispatcher.BeginInvoke(_exitApp);
                return OperationResult.Success("正在安全退出");

            default:
                throw new NotSupportedException($"未知的 RPC 方法: {method}");
        }
    }

    private void SendResponse(string id, bool ok, object? data, string? error)
    {
        var wv = _webView;
        if (wv == null || string.IsNullOrEmpty(id)) return;
        var json = JsonSerializer.Serialize(new { type = "response", id, ok, data, error }, JsonOpt);
        _ = _window.Dispatcher.BeginInvoke(() =>
        {
            try { wv.PostWebMessageAsJson(json); } catch { }
        });
    }

    private static string GetString(JsonElement el, string prop) =>
        el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

    private static bool TryGetString(JsonElement el, string prop, out string value)
    {
        value = "";
        if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String)
        {
            value = v.GetString() ?? "";
            return true;
        }
        return false;
    }

    private static bool GetBool(JsonElement el, string prop, bool fallback) =>
        el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : fallback;

    private static int GetInt(JsonElement el, string prop, int fallback) =>
        el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : fallback;
}

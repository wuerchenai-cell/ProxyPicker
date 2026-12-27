using System.Collections.Concurrent;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using ProxyPicker.Core.Apps;

namespace ProxyPicker.Host.Services;

/// <summary>
/// ProxyPicker 8.0 Windows 原生高分辨率应用图标提取器：
/// - 优先通过 Windows Shell IShellItemImageFactory 读取已注册入口 (shell:AppsFolder\&lt;AUMID&gt;) 的 96px 真彩色图标（原生支持 MSIX / 商店应用 / 矢量包图）；
/// - 次选通过 IShellItemImageFactory 读取 .exe 文件 96px 原生高清图，再回退 ExtractAssociatedIcon；
/// - 通用计算非透明像素平均亮度，自动识别纯黑/深色单色图标并标记 NeedsLightBackdrop=true（深色主题下优雅衬浅底，绝不反色且绝不硬编码任何品牌）；
/// - 按 (AUMID + 文件路径 + 修改时间 + 大小) 有界缓存（上限 384 条），绝不缓存失败空结果，更新后自动失效。
/// </summary>
public static class NativeIconExtractor
{
    private const int MaxCacheEntries = 384;
    private const uint SIIGBF_BIGGERSIZEOK = 0x00000001;
    private const uint SIIGBF_ICONONLY = 0x00000004;

    private static readonly ConcurrentDictionary<string, SoftwareIdentityService.IconLoadResult> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static string GetIconDataUrl(string fullPath) =>
        GetRichIcon(null, fullPath).DataUrl;

    public static SoftwareIdentityService.IconLoadResult GetRichIcon(string? appUserModelId, string? fullPath)
    {
        var aumid = (appUserModelId ?? "").Trim();
        var path = (fullPath ?? "").Trim();
        if (string.IsNullOrEmpty(aumid) && (string.IsNullOrEmpty(path) || !File.Exists(path)))
            return default;

        string stamp = "";
        if (!string.IsNullOrEmpty(path) && File.Exists(path))
        {
            try
            {
                var fi = new FileInfo(path);
                stamp = $"{fi.LastWriteTimeUtc.Ticks}:{fi.Length}";
            }
            catch { }
        }

        string cacheKey = $"{aumid}|{path}|{stamp}";
        if (Cache.TryGetValue(cacheKey, out var cached))
            return cached;

        Bitmap? bmp = null;

        // 1. 优先从 Windows Shell 注册应用入口读取 96px 真彩色入口图（与开始菜单、任务栏一致）
        if (!string.IsNullOrEmpty(aumid) && !aumid.Contains('/') && !aumid.StartsWith('\\'))
        {
            bmp = TryLoadViaShellImageFactory($"shell:AppsFolder\\{aumid}", 96);
        }

        // 2. 次选直接通过 Shell ImageFactory 读取本地可执行文件 96px 高清图标
        if (bmp == null && !string.IsNullOrEmpty(path) && File.Exists(path))
        {
            bmp = TryLoadViaShellImageFactory(path, 96);
        }

        // 3. 回退经典 Win32 ExtractAssociatedIcon
        if (bmp == null && !string.IsNullOrEmpty(path) && File.Exists(path))
        {
            try
            {
                using var ico = Icon.ExtractAssociatedIcon(path);
                if (ico != null) bmp = ico.ToBitmap();
            }
            catch { }
        }

        if (bmp == null) return default;

        try
        {
            bool needsLightBackdrop = AnalyzeNeedsLightBackdrop(bmp);
            using var ms = new MemoryStream();
            bmp.Save(ms, ImageFormat.Png);
            var res = new SoftwareIdentityService.IconLoadResult(
                "data:image/png;base64," + Convert.ToBase64String(ms.ToArray()),
                needsLightBackdrop);

            if (Cache.Count >= MaxCacheEntries) Cache.Clear();
            Cache[cacheKey] = res;
            return res;
        }
        catch
        {
            return default;
        }
        finally
        {
            bmp.Dispose();
        }
    }

    /// <summary>
    /// 通用亮度检测：若图标有效可见像素（Alpha &gt; 40）平均感知亮度偏暗（&lt; 62 / 255）且低饱和度，
    /// 说明在深色石墨背景下会融进底色，自动建议前端为其添加柔浅底托（绝不反色，绝不硬编码任何应用名！）。
    /// </summary>
    private static bool AnalyzeNeedsLightBackdrop(Bitmap bmp)
    {
        try
        {
            int w = bmp.Width;
            int h = bmp.Height;
            int stepX = Math.Max(1, w / 24);
            int stepY = Math.Max(1, h / 24);

            double lumSum = 0;
            double satSum = 0;
            int visiblePixels = 0;

            for (int y = 0; y < h; y += stepY)
            {
                for (int x = 0; x < w; x += stepX)
                {
                    var c = bmp.GetPixel(x, y);
                    if (c.A < 48) continue;
                    visiblePixels++;
                    double lum = 0.299 * c.R + 0.587 * c.G + 0.114 * c.B;
                    int max = Math.Max(c.R, Math.Max(c.G, c.B));
                    int min = Math.Min(c.R, Math.Min(c.G, c.B));
                    lumSum += lum;
                    satSum += (max - min);
                }
            }

            if (visiblePixels < 8) return false;
            double avgLum = lumSum / visiblePixels;
            double avgSat = satSum / visiblePixels;
            return avgLum < 68.0 && avgSat < 42.0;
        }
        catch
        {
            return false;
        }
    }

    private static Bitmap? TryLoadViaShellImageFactory(string parsingName, int px)
    {
        IntPtr hBitmap = IntPtr.Zero;
        try
        {
            Guid iid = typeof(IShellItemImageFactory).GUID;
            int hr = SHCreateItemFromParsingName(parsingName, IntPtr.Zero, ref iid, out var factory);
            if (hr < 0 || factory == null) return null;
            try
            {
                hr = factory.GetImage(new SIZE { cx = px, cy = px }, SIIGBF_ICONONLY | SIIGBF_BIGGERSIZEOK, out hBitmap);
                if (hr < 0 || hBitmap == IntPtr.Zero) return null;

                // 直接保留 32bpp PARGB 透明通道，避免 Image.FromHbitmap 丢失 Alpha 导致黑边！
                return CreateArgbBitmapFromHBitmap(hBitmap);
            }
            finally
            {
                Marshal.FinalReleaseComObject(factory);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hBitmap != IntPtr.Zero)
                DeleteObject(hBitmap);
        }
    }

    private static Bitmap? CreateArgbBitmapFromHBitmap(IntPtr hBitmap)
    {
        var raw = GetObject(hBitmap, Marshal.SizeOf<BITMAP>(), out var bm);
        if (raw == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0)
            return Image.FromHbitmap(hBitmap);

        int w = bm.bmWidth;
        int h = Math.Abs(bm.bmHeight);
        if (bm.bmBitsPixel != 32 || bm.bmBits == IntPtr.Zero)
            return Image.FromHbitmap(hBitmap);

        var result = new Bitmap(w, h, PixelFormat.Format32bppArgb);
        var data = result.LockBits(new Rectangle(0, 0, w, h), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
        try
        {
            int stride = w * 4;
            var rowBuf = new byte[stride];
            for (int y = 0; y < h; y++)
            {
                int srcY = bm.bmHeight > 0 ? (h - 1 - y) : y;
                IntPtr srcPtr = IntPtr.Add(bm.bmBits, srcY * bm.bmWidthBytes);
                Marshal.Copy(srcPtr, rowBuf, 0, stride);
                Marshal.Copy(rowBuf, 0, IntPtr.Add(data.Scan0, y * data.Stride), stride);
            }
        }
        finally
        {
            result.UnlockBits(data);
        }
        return result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIZE { public int cx; public int cy; }

    [StructLayout(LayoutKind.Sequential)]
    private struct BITMAP
    {
        public int bmType;
        public int bmWidth;
        public int bmHeight;
        public int bmWidthBytes;
        public ushort bmPlanes;
        public ushort bmBitsPixel;
        public IntPtr bmBits;
    }

    [ComImport, Guid("bcc18b79-ba16-442f-80c4-8a59c30c463b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItemImageFactory
    {
        [PreserveSig]
        int GetImage(SIZE size, uint flags, out IntPtr phbm);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHCreateItemFromParsingName(
        string pszPath,
        IntPtr pbc,
        ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItemImageFactory ppv);

    [DllImport("gdi32.dll", ExactSpelling = true)]
    private static extern bool DeleteObject(IntPtr hObject);

    [DllImport("gdi32.dll", ExactSpelling = true)]
    private static extern int GetObject(IntPtr hgdiobj, int cbBuffer, out BITMAP lpvObject);
}

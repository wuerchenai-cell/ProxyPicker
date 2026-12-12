using System;
using System.IO;
using System.Reflection;

namespace ProxyPicker.App
{
    /// <summary>单文件内嵌程序集解析器：从主 EXE 资源加载 ProxyPicker.Core/Platform/Engine，零外部 DLL 依赖。</summary>
    internal static class EmbeddedAssemblyLoader
    {
        static int _installed;

        public static void Install()
        {
            if (System.Threading.Interlocked.Exchange(ref _installed, 1) != 0) return;
            AppDomain.CurrentDomain.AssemblyResolve += OnResolve;
        }

        static Assembly OnResolve(object sender, ResolveEventArgs args)
        {
            string shortName = new AssemblyName(args.Name).Name;
            if (string.IsNullOrEmpty(shortName) || !shortName.StartsWith("ProxyPicker.", StringComparison.OrdinalIgnoreCase))
                return null;

            string resName = "ProxyPicker.Libs." + shortName + ".dll";
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(resName))
            {
                if (s == null) return null;
                byte[] buf = new byte[s.Length];
                int read = 0;
                while (read < buf.Length)
                {
                    int n = s.Read(buf, read, buf.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
                return Assembly.Load(buf);
            }
        }
    }
}

using System;
using System.Runtime.CompilerServices;

namespace ProxyPicker.App
{
    internal static class Program
    {
        [STAThread]
        public static void Main(string[] args)
        {
            EmbeddedAssemblyLoader.Install();
            RunCore(args ?? new string[0]);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void RunCore(string[] args) => AppBootstrap.Run(args);
    }
}

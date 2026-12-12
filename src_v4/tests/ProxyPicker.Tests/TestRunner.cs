using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;

namespace ProxyPicker.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class TestFactAttribute : Attribute { }

    public static class AssertEx
    {
        public static void True(bool cond, string msg = "")
        {
            if (!cond) throw new Exception("Assert.True failed: " + msg);
        }

        public static void False(bool cond, string msg = "")
        {
            if (cond) throw new Exception("Assert.False failed: " + msg);
        }

        public static void Equal<T>(T expected, T actual, string msg = "")
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new Exception("Assert.Equal failed: expected=[" + expected + "] actual=[" + actual + "] " + msg);
        }

        public static void Contains(string needle, string haystack, string msg = "")
        {
            if (haystack == null || haystack.IndexOf(needle ?? "", StringComparison.OrdinalIgnoreCase) < 0)
                throw new Exception("Assert.Contains failed: needle=[" + needle + "] " + msg);
        }
    }

    internal static class Program
    {
        public static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            var swTotal = Stopwatch.StartNew();
            int pass = 0, fail = 0;

            var asm = Assembly.GetExecutingAssembly();
            var methods = asm.GetTypes()
                .OrderBy(t => t.Name, StringComparer.Ordinal)
                .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static)
                    .Where(m => m.GetCustomAttribute<TestFactAttribute>() != null)
                    .OrderBy(m => m.Name, StringComparer.Ordinal));

            foreach (var m in methods)
            {
                var sw = Stopwatch.StartNew();
                string name = m.DeclaringType.Name + "." + m.Name;
                try
                {
                    object inst = m.IsStatic ? null : Activator.CreateInstance(m.DeclaringType);
                    object ret = m.Invoke(inst, null);
                    if (ret is Task t) t.GetAwaiter().GetResult();
                    sw.Stop();
                    pass++;
                    Console.WriteLine("PASS  [" + sw.ElapsedMilliseconds + "ms] " + name);
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    fail++;
                    var inner = ex is TargetInvocationException tie && tie.InnerException != null ? tie.InnerException : ex;
                    Console.WriteLine("FAIL  [" + sw.ElapsedMilliseconds + "ms] " + name + " -> " + inner.Message);
                }
            }

            swTotal.Stop();
            Console.WriteLine();
            Console.WriteLine("TOTAL=" + (pass + fail) + " PASS=" + pass + " FAIL=" + fail + " ELAPSED=" + swTotal.ElapsedMilliseconds + "ms");
            return fail == 0 ? 0 : 1;
        }
    }
}

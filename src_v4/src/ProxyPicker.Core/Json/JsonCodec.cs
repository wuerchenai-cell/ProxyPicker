using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Web.Script.Serialization;

namespace ProxyPicker.Core.Json
{
    /// <summary>
    /// 零外部依赖 JSON 编解码与安全取值工具（基于 .NET 4.8 内置 JavaScriptSerializer）。
    /// </summary>
    public static class JsonCodec
    {
        static JavaScriptSerializer CreateSerializer()
        {
            return new JavaScriptSerializer
            {
                MaxJsonLength = 32 * 1024 * 1024,
                RecursionLimit = 100
            };
        }

        public static Dictionary<string, object> ParseObject(string json)
        {
            if (string.IsNullOrWhiteSpace(json)) return null;
            try
            {
                var obj = CreateSerializer().DeserializeObject(json);
                return AsObject(obj);
            }
            catch
            {
                return null;
            }
        }

        public static Dictionary<string, object> AsObject(object val)
        {
            if (val is Dictionary<string, object> d) return d;
            if (val is IDictionary dict)
            {
                var copy = new Dictionary<string, object>(StringComparer.Ordinal);
                foreach (DictionaryEntry e in dict)
                    copy[Convert.ToString(e.Key, CultureInfo.InvariantCulture) ?? ""] = e.Value;
                return copy;
            }
            return null;
        }

        public static Dictionary<string, object> Obj(Dictionary<string, object> root, string key)
        {
            if (root == null || string.IsNullOrEmpty(key)) return null;
            object v;
            return root.TryGetValue(key, out v) ? AsObject(v) : null;
        }

        public static object[] Arr(Dictionary<string, object> root, string key)
        {
            if (root == null || string.IsNullOrEmpty(key)) return null;
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return null;
            if (v is object[] a) return a;
            if (v is ArrayList al) return al.ToArray();
            if (v is IEnumerable en && !(v is string))
            {
                var list = new List<object>();
                foreach (var it in en) list.Add(it);
                return list.ToArray();
            }
            return null;
        }

        public static string Str(Dictionary<string, object> root, string key, string fallback = "")
        {
            if (root == null || string.IsNullOrEmpty(key)) return fallback;
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return fallback;
            return Convert.ToString(v, CultureInfo.InvariantCulture) ?? fallback;
        }

        public static bool Bool(Dictionary<string, object> root, string key, bool fallback = false)
        {
            if (root == null || string.IsNullOrEmpty(key)) return fallback;
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return fallback;
            if (v is bool b) return b;
            bool parsed;
            return bool.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), out parsed) ? parsed : fallback;
        }

        public static int Int(Dictionary<string, object> root, string key, int fallback = 0)
        {
            if (root == null || string.IsNullOrEmpty(key)) return fallback;
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return fallback;
            if (v is int i) return i;
            if (v is long l) return (int)Math.Max(int.MinValue, Math.Min(int.MaxValue, l));
            if (v is double d) return (int)Math.Round(d);
            int parsed;
            return int.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out parsed) ? parsed : fallback;
        }

        public static long Long(Dictionary<string, object> root, string key, long fallback = 0)
        {
            if (root == null || string.IsNullOrEmpty(key)) return fallback;
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return fallback;
            if (v is long l) return l;
            if (v is int i) return i;
            if (v is double d) return (long)Math.Round(d);
            long parsed;
            return long.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), NumberStyles.Any, CultureInfo.InvariantCulture, out parsed) ? parsed : fallback;
        }

        public static string Stringify(object value, bool pretty = false)
        {
            string raw = CreateSerializer().Serialize(value);
            return pretty ? PrettyFormat(raw) : raw;
        }

        static string PrettyFormat(string json)
        {
            if (string.IsNullOrEmpty(json)) return "{}";
            var sb = new StringBuilder(json.Length + 128);
            bool inStr = false;
            bool escaped = false;
            int indent = 0;
            for (int i = 0; i < json.Length; i++)
            {
                char ch = json[i];
                if (inStr)
                {
                    sb.Append(ch);
                    if (escaped) escaped = false;
                    else if (ch == '\\') escaped = true;
                    else if (ch == '"') inStr = false;
                    continue;
                }
                switch (ch)
                {
                    case '"':
                        inStr = true;
                        sb.Append(ch);
                        break;
                    case '{':
                    case '[':
                        sb.Append(ch);
                        if (i + 1 < json.Length && json[i + 1] != '}' && json[i + 1] != ']')
                        {
                            sb.AppendLine();
                            indent++;
                            sb.Append(' ', indent * 2);
                        }
                        break;
                    case '}':
                    case ']':
                        if (i > 0 && json[i - 1] != '{' && json[i - 1] != '[')
                        {
                            sb.AppendLine();
                            indent = Math.Max(0, indent - 1);
                            sb.Append(' ', indent * 2);
                        }
                        sb.Append(ch);
                        break;
                    case ',':
                        sb.Append(ch);
                        sb.AppendLine();
                        sb.Append(' ', indent * 2);
                        break;
                    case ':':
                        sb.Append(": ");
                        break;
                    default:
                        if (!char.IsWhiteSpace(ch)) sb.Append(ch);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}

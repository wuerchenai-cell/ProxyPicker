using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Security
{
    /// <summary>日志与诊断文本强脱敏器：确保固定 IP 凭据、密码（含 URL 编码与短口令）、Bearer Token 及本机用户目录绝不外泄。</summary>
    public sealed class LogRedactor
    {
        readonly object _gate = new object();
        readonly HashSet<string> _secrets = new HashSet<string>(StringComparer.Ordinal);

        static readonly Regex RxUrlCred = new Regex(@"(?i)(socks5h?|https?)://([^:@\s/]+):([^@\s/]+)@", RegexOptions.Compiled);
        static readonly Regex RxPasswordField = new Regex(@"(?i)((?:password|pass|pwd|密码)\s*[:=]\s*[""']?)([^""'\s,}\r\n]+)", RegexOptions.Compiled);
        static readonly Regex RxBearer = new Regex(@"(?i)(Bearer\s+)([A-Za-z0-9._\-]+)", RegexOptions.Compiled);
        static readonly Regex RxUsersPath = new Regex(@"(?i)([A-Z]:[\\/]+Users[\\/]+)([^\\/\s""']+)", RegexOptions.Compiled);

        public void RegisterVault(StaticChannelVault vault)
        {
            if (vault?.Channels == null) return;
            lock (_gate)
            {
                foreach (var ch in vault.Channels)
                {
                    if (ch == null) continue;
                    if (!string.IsNullOrEmpty(ch.Password))
                    {
                        if (ch.Password.Length >= 3)
                        {
                            _secrets.Add(ch.Password);
                            string b64Pass = Convert.ToBase64String(Encoding.UTF8.GetBytes(ch.Password));
                            if (b64Pass.Length >= 4) _secrets.Add(b64Pass);
                        }
                        string esc = Uri.EscapeDataString(ch.Password);
                        if (esc.Length >= 4) _secrets.Add(esc);
                        if (!string.IsNullOrEmpty(ch.Username))
                        {
                            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(ch.Username + ":" + ch.Password));
                            if (b64.Length >= 6) _secrets.Add(b64);
                        }
                    }
                    if (!string.IsNullOrEmpty(ch.Username) && ch.Username.Length >= 4)
                    {
                        _secrets.Add(ch.Username);
                        string escU = Uri.EscapeDataString(ch.Username);
                        if (escU.Length >= 4) _secrets.Add(escU);
                    }
                    if (!string.IsNullOrEmpty(ch.Host) && ch.Host.Length >= 7) _secrets.Add(ch.Host);
                }
            }
        }

        public void RegisterSecret(string secret)
        {
            if (string.IsNullOrEmpty(secret) || secret.Length < 4) return;
            lock (_gate)
            {
                _secrets.Add(secret);
                string esc = Uri.EscapeDataString(secret);
                if (esc.Length >= 4) _secrets.Add(esc);
            }
        }

        public string Apply(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            string text = RxUrlCred.Replace(input, "$1://<user>:<secret>@");
            text = RxPasswordField.Replace(text, "$1<secret>");
            text = RxBearer.Replace(text, "$1<token>");
            text = RxUsersPath.Replace(text, "$1<user>");

            List<string> snapshot;
            lock (_gate) { snapshot = new List<string>(_secrets); }
            snapshot.Sort((a, b) => b.Length.CompareTo(a.Length));
            foreach (var s in snapshot)
            {
                if (!string.IsNullOrEmpty(s))
                    text = text.Replace(s, "***");
            }
            return text;
        }
    }
}

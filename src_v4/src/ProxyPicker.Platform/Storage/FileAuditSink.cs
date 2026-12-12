using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Security;

namespace ProxyPicker.Platform.Storage
{
    /// <summary>全脱敏审计日志写入器（512 KiB 自动轮转，绝不落盘明文密码或凭据）。</summary>
    public sealed class FileAuditSink : IAuditSink
    {
        const long MaxBytes = 512 * 1024;
        readonly object _gate = new object();
        readonly string _logPath;
        readonly LogRedactor _redactor;
        readonly bool _suppressDisk;
        readonly List<AuditEntry> _ring = new List<AuditEntry>();

        public FileAuditSink(string dataDir, LogRedactor redactor, bool suppressDisk = false)
        {
            _redactor = redactor;
            _suppressDisk = suppressDisk;
            _logPath = Path.Combine(dataDir ?? "", "actions.log");
            if (!suppressDisk && !string.IsNullOrEmpty(dataDir))
            {
                try { Directory.CreateDirectory(dataDir); } catch { }
            }
        }

        public void Record(string category, string message)
        {
            string cat = string.IsNullOrWhiteSpace(category) ? "INFO" : category.Trim().ToUpperInvariant();
            string clean = _redactor != null ? _redactor.Apply(message ?? "") : (message ?? "");
            string ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            var entry = new AuditEntry { Timestamp = ts, Category = cat, Message = clean };

            lock (_gate)
            {
                _ring.Add(entry);
                if (_ring.Count > 300) _ring.RemoveAt(0);
                if (_suppressDisk) return;
                try
                {
                    if (File.Exists(_logPath) && new FileInfo(_logPath).Length > MaxBytes)
                    {
                        string bak = _logPath + ".1";
                        if (File.Exists(bak)) File.Delete(bak);
                        File.Move(_logPath, bak);
                    }
                    File.AppendAllText(_logPath, "[" + ts + "] " + cat + " " + clean + Environment.NewLine, new UTF8Encoding(false));
                }
                catch { }
            }
        }

        public void RecordError(Exception ex, string context)
        {
            string msg = (string.IsNullOrWhiteSpace(context) ? "异常" : context) + "：" + (ex != null ? ex.Message : "未知错误");
            Record("ERROR", msg);
        }

        public List<AuditEntry> ReadRecent(int maxCount = 200)
        {
            var list = new List<AuditEntry>();
            lock (_gate)
            {
                if (_suppressDisk || !File.Exists(_logPath))
                {
                    for (int i = _ring.Count - 1; i >= 0 && list.Count < maxCount; i--)
                        list.Add(_ring[i]);
                    return list;
                }
                try
                {
                    string[] lines = File.ReadAllLines(_logPath, Encoding.UTF8);
                    for (int i = lines.Length - 1; i >= 0 && list.Count < maxCount; i--)
                    {
                        string l = (lines[i] ?? "").Trim();
                        if (l.Length < 22 || l[0] != '[') continue;
                        int rb = l.IndexOf(']');
                        if (rb <= 1 || rb + 2 >= l.Length) continue;
                        string ts = l.Substring(1, rb - 1);
                        string rest = l.Substring(rb + 1).Trim();
                        int sp = rest.IndexOf(' ');
                        string cat = sp > 0 ? rest.Substring(0, sp) : "INFO";
                        string msg = sp > 0 ? rest.Substring(sp + 1).Trim() : rest;
                        list.Add(new AuditEntry { Timestamp = ts, Category = cat, Message = msg });
                    }
                }
                catch { }
            }
            return list;
        }
    }
}

using System;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Engine
{
    /// <summary>线程安全的单一不可变状态快照仓库（每次读取与广播均提供深隔离副本）。</summary>
    public sealed class AppStateStore
    {
        readonly object _gate = new object();
        AppStateSnapshot _current = new AppStateSnapshot();

        public event Action<AppStateSnapshot> Changed;
        public event Action<string, string, string> ToastEmitted;

        public AppStateSnapshot GetSnapshot()
        {
            lock (_gate) { return _current.Clone(); }
        }

        public void Update(Action<AppStateSnapshot> mutator)
        {
            if (mutator == null) return;
            AppStateSnapshot next;
            lock (_gate)
            {
                var draft = _current.Clone();
                mutator(draft);
                _current = draft;
                next = draft.Clone();
            }
            var h = Changed;
            if (h != null) h(next);
        }

        public void EmitToast(string title, string body, string tone = "info")
        {
            var h = ToastEmitted;
            if (h != null) h(title ?? "", body ?? "", tone ?? "info");
        }
    }
}

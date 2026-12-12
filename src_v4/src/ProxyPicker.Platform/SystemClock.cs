using System;
using ProxyPicker.Core.Abstractions;

namespace ProxyPicker.Platform
{
    public sealed class SystemClock : IClock
    {
        public DateTime UtcNow => DateTime.UtcNow;
        public DateTime Now => DateTime.Now;
    }
}

using System;
using System.Windows;
using Microsoft.Win32;
using ProxyPicker.Core.Models;

namespace ProxyPicker.App.Theme
{
    public static class ThemeManager
    {
        static ResourceDictionary _active;
        public static bool IsDark { get; private set; }

        public static bool DetectWindowsDark()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object v = key?.GetValue("AppsUseLightTheme");
                    if (v is int i) return i == 0;
                }
            }
            catch { }
            return false;
        }

        public static void Apply(ResourceDictionary root, ThemePreference pref)
        {
            if (root == null) return;
            bool dark = pref == ThemePreference.Dark || (pref == ThemePreference.System && DetectWindowsDark());
            IsDark = dark;
            string uri = dark
                ? "pack://application:,,,/ProxyPicker;component/Theme/ThemeDark.xaml"
                : "pack://application:,,,/ProxyPicker;component/Theme/ThemeLight.xaml";
            var next = new ResourceDictionary { Source = new Uri(uri, UriKind.Absolute) };
            if (_active != null) root.MergedDictionaries.Remove(_active);
            root.MergedDictionaries.Insert(0, next);
            _active = next;
        }
    }
}

using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace ProxyPicker.App.Theme
{
    public sealed class BoolToVisConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
            (value is bool b && b) ? Visibility.Visible : Visibility.Collapsed;
        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
            value is Visibility v && v == Visibility.Visible;
    }

    public sealed class InvBoolToVisConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
            (value is bool b && b) ? Visibility.Collapsed : Visibility.Visible;
        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
            !(value is Visibility v && v == Visibility.Visible);
    }

    public sealed class IntEqualsToBoolConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            int cur = value is int i ? i : -1;
            int target;
            return int.TryParse(parameter?.ToString(), out target) && cur == target;
        }
        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            int target;
            if (value is bool b && b && int.TryParse(parameter?.ToString(), out target)) return target;
            return Binding.DoNothing;
        }
    }
}

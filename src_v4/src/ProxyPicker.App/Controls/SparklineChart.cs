using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;

namespace ProxyPicker.App.Controls
{
    /// <summary>轻量化三色实时网速曲线控件（仅窗口可见且有新数据时重绘，隐藏到托盘 0% CPU 耗电）。</summary>
    public sealed class SparklineChart : FrameworkElement
    {
        const int MaxSamples = 40;
        readonly List<double> _primary = new List<double>();
        readonly List<double> _static = new List<double>();
        readonly List<double> _direct = new List<double>();
        double _peak = 16384;
        bool _isLive = true;

        public void SetLive(bool live) => _isLive = live;

        public void PushSample(long primaryBps, long staticBps, long directBps)
        {
            PushList(_primary, primaryBps);
            PushList(_static, staticBps);
            PushList(_direct, directBps);

            double localMax = 8192;
            for (int i = 0; i < _primary.Count; i++) localMax = Math.Max(localMax, _primary[i]);
            for (int i = 0; i < _static.Count; i++) localMax = Math.Max(localMax, _static[i]);
            for (int i = 0; i < _direct.Count; i++) localMax = Math.Max(localMax, _direct[i]);
            _peak = _peak * 0.72 + (localMax * 1.18) * 0.28;

            if (_isLive && IsVisible) InvalidateVisual();
        }

        public void LoadDemoSamples()
        {
            _primary.Clear(); _static.Clear(); _direct.Clear();
            double[] p = { 12, 18, 25, 22, 34, 48, 41, 36, 52, 61, 44, 38, 46, 58, 64, 52, 49, 55 };
            double[] s = { 28, 35, 31, 44, 62, 58, 72, 66, 80, 74, 88, 92, 78, 84, 96, 86, 90, 94 };
            double[] d = { 4, 6, 5, 8, 7, 10, 8, 6, 9, 11, 7, 6, 8, 10, 9, 7, 8, 6 };
            for (int i = 0; i < p.Length; i++)
            {
                _primary.Add(p[i] * 1024);
                _static.Add(s[i] * 1024);
                _direct.Add(d[i] * 1024);
            }
            _peak = 115 * 1024;
            InvalidateVisual();
        }

        static void PushList(List<double> list, long val)
        {
            list.Add(Math.Max(0, val));
            if (list.Count > MaxSamples) list.RemoveAt(0);
        }

        protected override void OnRender(DrawingContext dc)
        {
            base.OnRender(dc);
            double w = ActualWidth;
            double h = ActualHeight;
            if (w <= 8 || h <= 8) return;

            var gridBrush = TryFindResource("Brush.Border") as Brush ?? Brushes.LightGray;
            var gridPen = new Pen(gridBrush, 0.7) { DashStyle = DashStyles.Dash };
            dc.DrawLine(gridPen, new Point(0, h * 0.33), new Point(w, h * 0.33));
            dc.DrawLine(gridPen, new Point(0, h * 0.66), new Point(w, h * 0.66));

            DrawSeries(dc, _direct, TryColor("Color.Direct", Color.FromRgb(100, 116, 139)), w, h, fillAlpha: 22);
            DrawSeries(dc, _primary, TryColor("Color.Accent", Color.FromRgb(37, 99, 235)), w, h, fillAlpha: 34);
            DrawSeries(dc, _static, TryColor("Color.Static", Color.FromRgb(124, 58, 237)), w, h, fillAlpha: 38);
        }

        void DrawSeries(DrawingContext dc, List<double> values, Color color, double w, double h, byte fillAlpha)
        {
            if (values.Count < 2) return;
            var pts = new Point[values.Count];
            double stepX = w / (MaxSamples - 1);
            double startX = w - (values.Count - 1) * stepX;

            for (int i = 0; i < values.Count; i++)
            {
                double norm = Math.Min(1.0, Math.Pow(values[i] / Math.Max(1.0, _peak), 0.62));
                double x = startX + i * stepX;
                double y = h - 4 - norm * (h - 10);
                pts[i] = new Point(x, y);
            }

            var geo = new StreamGeometry();
            using (var ctx = geo.Open())
            {
                ctx.BeginFigure(pts[0], false, false);
                for (int i = 1; i < pts.Length; i++)
                {
                    var prev = pts[i - 1];
                    var cur = pts[i];
                    double midX = (prev.X + cur.X) * 0.5;
                    ctx.BezierTo(new Point(midX, prev.Y), new Point(midX, cur.Y), cur, true, true);
                }
            }
            geo.Freeze();

            var fillGeo = new StreamGeometry();
            using (var ctx = fillGeo.Open())
            {
                ctx.BeginFigure(new Point(pts[0].X, h), true, true);
                ctx.LineTo(pts[0], false, false);
                for (int i = 1; i < pts.Length; i++)
                {
                    var prev = pts[i - 1];
                    var cur = pts[i];
                    double midX = (prev.X + cur.X) * 0.5;
                    ctx.BezierTo(new Point(midX, prev.Y), new Point(midX, cur.Y), cur, false, false);
                }
                ctx.LineTo(new Point(pts[pts.Length - 1].X, h), false, false);
            }
            fillGeo.Freeze();

            var grad = new LinearGradientBrush(Color.FromArgb(fillAlpha, color.R, color.G, color.B), Color.FromArgb(0, color.R, color.G, color.B), 90);
            grad.Freeze();
            dc.DrawGeometry(grad, null, fillGeo);

            var pen = new Pen(new SolidColorBrush(color), 2.0) { LineJoin = PenLineJoin.Round, StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            pen.Freeze();
            dc.DrawGeometry(null, pen, geo);
        }

        Color TryColor(string key, Color fallback)
        {
            object obj = TryFindResource(key);
            return obj is Color c ? c : fallback;
        }
    }
}

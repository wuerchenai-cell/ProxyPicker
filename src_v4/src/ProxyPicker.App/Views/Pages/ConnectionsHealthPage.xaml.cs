using System.Windows.Controls;

namespace ProxyPicker.App.Views.Pages
{
    public partial class ConnectionsHealthPage : UserControl
    {
        public ConnectionsHealthPage() => InitializeComponent();
        public void PushTrafficPoint(long p, long s, long d) => TrafficSparkline.PushSample(p, s, d);
        public void SetSparklineLive(bool live) => TrafficSparkline.SetLive(live);
        public void LoadDemoSparkline() => TrafficSparkline.LoadDemoSamples();
    }
}

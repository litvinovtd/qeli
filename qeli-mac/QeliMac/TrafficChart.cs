using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Qeli.Shared.Model;

namespace QeliMac;

public sealed class TrafficChart : Control
{
    private static readonly Pen DownloadPen = new(new SolidColorBrush(Color.Parse("#269ACB")), 1.5);
    private static readonly Pen UploadPen = new(new SolidColorBrush(Color.Parse("#E59A35")), 1.5);
    private TrafficHistory.Rate[] _samples = [];
    internal double Maximum { get; private set; }

    internal void Update(IReadOnlyCollection<TrafficHistory.Rate> samples)
    {
        _samples = samples.ToArray();
        Maximum = _samples.Length == 0 ? 0 : Math.Max(1, _samples.Max(s => Math.Max(s.Up, s.Down)));
        InvalidateVisual();
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        if (_samples.Length < 2 || Bounds.Width < 2 || Bounds.Height < 2) return;
        DrawLine(DownloadPen, upload: false);
        DrawLine(UploadPen, upload: true);

        void DrawLine(Pen pen, bool upload)
        {
            var geometry = new StreamGeometry();
            using (var line = geometry.Open())
            {
                for (int i = 0; i < _samples.Length; i++)
                {
                    var sample = _samples[i];
                    var rate = upload ? sample.Up : sample.Down;
                    var point = new Point(1 + (Bounds.Width - 2) * i / (TrafficHistory.Capacity - 1),
                        1 + (Bounds.Height - 2) * (1 - rate / Maximum));
                    if (i == 0) line.BeginFigure(point, isFilled: false);
                    else line.LineTo(point);
                }
                line.EndFigure(isClosed: false);
            }
            context.DrawGeometry(null, pen, geometry);
        }
    }
}

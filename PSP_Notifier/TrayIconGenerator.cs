using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace PSP_Notifier
{
    internal static class TrayIconGenerator
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon CreateStatusIcon(PspHealthLevel level)
        {
            const int size = 32;
            using (Bitmap bmp = new Bitmap(size, size))
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.Clear(Color.Transparent);

                Color topColor;
                Color bottomColor;
                Color borderColor;

                switch (level)
                {
                    case PspHealthLevel.Healthy:
                        topColor = Color.FromArgb(46, 204, 113);    // Bright emerald green
                        bottomColor = Color.FromArgb(22, 138, 72);  // Rich dark green
                        borderColor = Color.FromArgb(14, 92, 48);
                        break;
                    case PspHealthLevel.Warning:
                        topColor = Color.FromArgb(251, 191, 36);    // Bright amber
                        bottomColor = Color.FromArgb(217, 119, 6);  // Deep amber
                        borderColor = Color.FromArgb(146, 64, 14);
                        break;
                    default:
                        topColor = Color.FromArgb(239, 68, 68);     // Bright crimson red
                        bottomColor = Color.FromArgb(185, 28, 28);  // Deep red
                        borderColor = Color.FromArgb(127, 29, 29);
                        break;
                }

                using (GraphicsPath shieldPath = CreateShieldPath())
                {
                    using (LinearGradientBrush fillBrush = new LinearGradientBrush(
                        new Rectangle(0, 0, size, size),
                        topColor,
                        bottomColor,
                        LinearGradientMode.Vertical))
                    {
                        g.FillPath(fillBrush, shieldPath);
                    }

                    using (Pen borderPen = new Pen(borderColor, 1.8f))
                    {
                        borderPen.LineJoin = LineJoin.Round;
                        g.DrawPath(borderPen, shieldPath);
                    }
                }

                DrawStatusGlyph(g, level);

                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (Icon tempIcon = Icon.FromHandle(hIcon))
                    {
                        return (Icon)tempIcon.Clone();
                    }
                }
                finally
                {
                    DestroyIcon(hIcon);
                }
            }
        }

        private static GraphicsPath CreateShieldPath()
        {
            GraphicsPath path = new GraphicsPath();
            path.StartFigure();
            path.AddLine(16f, 2f, 28f, 6.2f);
            path.AddLine(28f, 6.2f, 28f, 15.2f);
            path.AddBezier(28f, 21.5f, 23.5f, 26.8f, 18.8f, 29.1f, 16f, 30f);
            path.AddBezier(13.2f, 29.1f, 8.5f, 26.8f, 4f, 21.5f, 4f, 15.2f);
            path.AddLine(4f, 15.2f, 4f, 6.2f);
            path.CloseFigure();
            return path;
        }

        private static void DrawStatusGlyph(Graphics g, PspHealthLevel level)
        {
            using (Pen whitePen = new Pen(Color.White, 3.4f))
            {
                whitePen.StartCap = LineCap.Round;
                whitePen.EndCap = LineCap.Round;
                whitePen.LineJoin = LineJoin.Round;

                if (level == PspHealthLevel.Healthy)
                {
                    // Crisp white checkmark
                    g.DrawLines(whitePen, new[]
                    {
                        new PointF(9.8f, 16.4f),
                        new PointF(14.2f, 20.8f),
                        new PointF(22.4f, 11.4f)
                    });
                }
                else if (level == PspHealthLevel.Warning)
                {
                    // Crisp white exclamation mark
                    g.DrawLine(whitePen, 16f, 9.6f, 16f, 17.6f);
                    using (Brush whiteBrush = new SolidBrush(Color.White))
                    {
                        g.FillEllipse(whiteBrush, 14.1f, 20.6f, 3.8f, 3.8f);
                    }
                }
                else
                {
                    // Crisp white X
                    g.DrawLine(whitePen, 11.2f, 11.2f, 20.8f, 20.8f);
                    g.DrawLine(whitePen, 20.8f, 11.2f, 11.2f, 20.8f);
                }
            }
        }
    }
}

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Vigie.Core;

namespace Vigie.App;

/// <summary>
/// Mode de vérification visuelle : « SPIRUS.exe --snapshot dossier [--page chemin-à-analyser] »
/// affiche chaque page hors écran, l'enregistre en PNG, puis quitte.
/// </summary>
public static class Snapshot
{
    public static async Task RunAsync(MainWindow window, string dir, string scanPath)
    {
        try
        {
            Directory.CreateDirectory(dir);
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.ShowActivated = OnScreen;
            window.Left = OnScreen ? 60 : -5000;
            window.Top = OnScreen ? 40 : 0;
            window.Show();
            await Task.Delay(1500);

            if (!string.IsNullOrEmpty(scanPath))
            {
                var done = new TaskCompletionSource<ScanSummary>();
                App.Guardian.ScanCompleted += s => done.TrySetResult(s);
                window.StartScan(ScanKind.Custom, new[] { scanPath });
                await Task.Delay(120);
                Render(window, Path.Combine(dir, "scan-running.png"));
                var summary = await done.Task;
                await Task.Delay(900);
                Render(window, Path.Combine(dir, "scan-results.png"));

                var threat = summary.Threats.FirstOrDefault(t => File.Exists(t.Path)) ?? summary.Threats.FirstOrDefault();
                if (threat != null)
                {
                    var copy = new ScanResult
                    {
                        Path = threat.Path, DisplayPath = threat.DisplayPath, ThreatName = threat.ThreatName, Category = threat.Category,
                        Verdict = Verdict.Suspicious, Score = threat.Score, Reasons = threat.Reasons, Engine = threat.Engine
                    };
                    Notifications.ShowThreat(new ThreatAlert { Result = copy, Source = DetectionSource.RealTime });
                    await Task.Delay(900);
                    if (ToastWindow.Latest is { } toast) Render(toast, Path.Combine(dir, "toast.png"));
                }
            }

            foreach (var key in new[] { "dashboard", "scan", "protection", "quarantine", "journal", "settings" })
            {
                window.Navigate(key);
                await Task.Delay(800);
                Render(window, Path.Combine(dir, key + ".png"));
                if (OnScreen) CaptureScreen(window, Path.Combine(dir, "screen-" + key + ".png"));
            }
        }
        catch (Exception ex)
        {
            File.WriteAllText(Path.Combine(dir, "snapshot-error.txt"), ex.ToString());
        }
        App.Instance.ExitApplication();
    }

    /// <summary>SPIRUS_SNAPSHOT_ONSCREEN=1 : fenêtre visible, avec l'effet verre, et photographie de l'écran réel.</summary>
    public static bool OnScreen => Environment.GetEnvironmentVariable("SPIRUS_SNAPSHOT_ONSCREEN") == "1";

    private static void CaptureScreen(Window window, string file)
    {
        window.Activate();
        var dpi = VisualTreeHelper.GetDpi(window);
        int x = (int)(window.Left * dpi.DpiScaleX), y = (int)(window.Top * dpi.DpiScaleY);
        int w = (int)(window.ActualWidth * dpi.DpiScaleX), h = (int)(window.ActualHeight * dpi.DpiScaleY);
        using var bmp = new System.Drawing.Bitmap(w, h);
        using (var g = System.Drawing.Graphics.FromImage(bmp)) g.CopyFromScreen(x, y, 0, 0, new System.Drawing.Size(w, h));
        bmp.Save(file, System.Drawing.Imaging.ImageFormat.Png);
    }

    private static void Render(Window window, string file)
    {
        var content = (FrameworkElement)window.Content;
        double w = content.ActualWidth, h = content.ActualHeight;
        var dpi = VisualTreeHelper.GetDpi(window);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            if (window.Background is SolidColorBrush b && b.Color.A > 0) dc.DrawRectangle(b, null, new Rect(0, 0, w, h));
            else dc.DrawRectangle((Brush)Application.Current.FindResource("Bg"), null, new Rect(0, 0, w, h)); // fond de repli (sans effet verre)
            dc.DrawRectangle(new VisualBrush(content), null, new Rect(0, 0, w, h));
        }
        var rtb = new RenderTargetBitmap((int)Math.Ceiling(w * dpi.DpiScaleX), (int)Math.Ceiling(h * dpi.DpiScaleY), dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        rtb.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = File.Create(file);
        encoder.Save(fs);
    }
}

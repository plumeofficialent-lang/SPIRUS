using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Vigie.App;

/// <summary>Petits composants d'interface construits en code (lignes de réglage, sections).</summary>
public static class UiKit
{
    private static T R<T>(string key) => (T)Application.Current.FindResource(key);

    public static TextBlock Icon(string glyph, string brushKey = "Accent", double size = 17) => new()
    {
        Text = glyph,
        Style = R<Style>("Text.Icon"),
        FontSize = size,
        Foreground = R<Brush>(brushKey),
        HorizontalAlignment = HorizontalAlignment.Center
    };

    public static Border Badge(string glyph, string tone = "Accent") => BadgeCore(glyph, tone == "Danger" ? "Danger" : "Accent");

    private static Border BadgeCore(string glyph, string tone) => new()
    {
        Width = 20,
        VerticalAlignment = VerticalAlignment.Center,
        Child = Icon(glyph, tone == "Danger" ? "Danger" : "TextMuted", 16)
    };

    public static TextBlock SectionTitle(string text) => new()
    {
        Text = text,
        Style = R<Style>("Text.H3"),
        Margin = new Thickness(2, 22, 0, 8)
    };

    /// <summary>Ligne : icône, titre, description et un contrôle à droite.</summary>
    public static Border Row(string glyph, string title, string description, FrameworkElement right, string tone = "Accent")
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        if (glyph != null) grid.Children.Add(Badge(glyph, tone));

        var texts = new StackPanel { Margin = new Thickness(glyph != null ? 14 : 0, 0, 16, 0), VerticalAlignment = VerticalAlignment.Center };
        texts.Children.Add(new TextBlock { Text = title, FontSize = 13.5, TextWrapping = TextWrapping.Wrap });
        if (!string.IsNullOrEmpty(description))
            texts.Children.Add(new TextBlock { Text = description, Style = R<Style>("Text.Muted"), Margin = new Thickness(0, 3, 0, 0) });
        Grid.SetColumn(texts, 1);
        grid.Children.Add(texts);

        if (right != null)
        {
            right.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(right, 2);
            grid.Children.Add(right);
        }
        return new Border { Style = R<Style>("Row"), Padding = new Thickness(16, 11, 16, 11), Child = grid };
    }

    /// <summary>
    /// Regroupe les lignes consécutives d'un panneau dans une seule carte, séparées par de fins filets
    /// (au lieu d'une boîte par ligne) : présentation plus calme, à la manière des réglages de Windows.
    /// </summary>
    public static void Group(Panel panel)
    {
        var rowStyle = R<Style>("Row");
        var items = new System.Collections.Generic.List<UIElement>();
        foreach (UIElement child in panel.Children) items.Add(child);
        panel.Children.Clear();

        StackPanel current = null;
        foreach (var item in items)
        {
            if (item is Border b && b.Style == rowStyle)
            {
                if (current == null)
                {
                    current = new StackPanel();
                    panel.Children.Add(new Border { Style = R<Style>("Card"), Padding = new Thickness(0), Child = current, ClipToBounds = true });
                }
                double indent = b.Margin.Left;
                b.Style = R<Style>("Row.Flat");
                b.Margin = new Thickness(0);
                b.Padding = new Thickness(18 + indent, 13, 18, 13);
                b.BorderThickness = new Thickness(0, current.Children.Count == 0 ? 0 : 1, 0, 0);
                current.Children.Add(b);
            }
            else
            {
                current = null;
                panel.Children.Add(item);
            }
        }
    }

    public static Border Toggle(string glyph, string title, string description, bool value, Action<bool> changed, bool enabled = true, string tone = "Accent")
    {
        var box = new CheckBox { Style = R<Style>("Switch"), IsChecked = value, IsEnabled = enabled };
        box.Click += (_, _) => changed(box.IsChecked == true);
        var row = Row(glyph, title, description, box, tone);
        row.Cursor = enabled ? System.Windows.Input.Cursors.Hand : null;
        row.MouseLeftButtonUp += (_, e) =>
        {
            if (!enabled || e.OriginalSource is DependencyObject d && IsInside(d, box)) return;
            box.IsChecked = box.IsChecked != true;
            changed(box.IsChecked == true);
        };
        return row;
    }

    private static bool IsInside(DependencyObject d, DependencyObject container)
    {
        while (d != null)
        {
            if (d == container) return true;
            d = d is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        }
        return false;
    }

    public static Button Button(string text, RoutedEventHandler click, string style = "Btn.Secondary", string glyph = null)
    {
        object content = text;
        if (glyph != null)
        {
            var sp = new StackPanel { Orientation = Orientation.Horizontal };
            sp.Children.Add(new TextBlock { Text = glyph, Style = R<Style>("Text.Icon"), FontSize = 13, Margin = new Thickness(0, 0, 8, 0) });
            sp.Children.Add(new TextBlock { Text = text });
            content = sp;
        }
        var b = new Button { Content = content, Style = R<Style>(style) };
        b.Click += click;
        return b;
    }
}

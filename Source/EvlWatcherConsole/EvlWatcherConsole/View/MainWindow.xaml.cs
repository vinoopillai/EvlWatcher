using System;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace EvlWatcherConsole.View
{
    /// <summary>
    /// Interaktionslogik für MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        private void ConsoleTextBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (AutoscrollCheckBox.IsChecked == true)
            {
                // no Focus() here: refreshes happen every few seconds and would steal focus from other controls
                ConsoleTextbox.CaretIndex = ConsoleTextbox.Text.Length;
                ConsoleTextbox.ScrollToEnd();
            }
        }

        /// <summary>The default size is wide enough for every ban column; on a smaller screen, shrink to fit it.</summary>
        protected override void OnSourceInitialized(EventArgs e)
        {
            base.OnSourceInitialized(e);
            Rect area = SystemParameters.WorkArea;
            if (Width > area.Width)
                Width = Math.Max(MinWidth, area.Width);
            if (Height > area.Height)
                Height = Math.Max(MinHeight, area.Height);
            if (Left + Width > area.Right)
                Left = Math.Max(area.Left, area.Right - Width);
            if (Top + Height > area.Bottom)
                Top = Math.Max(area.Top, area.Bottom - Height);
        }

        /// <summary>Room taken by the list's border, padding and vertical scroll bar.</summary>
        private const double ListChrome = 30;

        /// <summary>Width for a list's fill column: what the other columns leave, but never less than <paramref name="minWidth"/>.</summary>
        public static double FillWidth(double listWidth, double otherColumnsWidth, double minWidth)
        {
            return Math.Max(minWidth, Math.Floor(listWidth - otherColumnsWidth - ListChrome));
        }

        /// <summary>Lets the Rule column (ban list) and the Pattern column (whitelist) take the width the other columns leave.</summary>
        private void FillColumnOnResize(object sender, SizeChangedEventArgs e)
        {
            if (!e.WidthChanged)
                return;
            if (sender == BanList)
                FillColumn(BanList, RuleColumn, 120);
            else if (sender == WhiteList)
                FillColumn(WhiteList, PatternColumn, 100);
        }

        private static void FillColumn(ListView list, GridViewColumn fill, double minWidth)
        {
            var view = list.View as GridView;
            if (view == null)
                return;
            double others = view.Columns.Where(c => c != fill).Sum(c => double.IsNaN(c.Width) ? c.ActualWidth : c.Width);
            fill.Width = FillWidth(list.ActualWidth, others, minWidth);
        }

        private void ListViewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.C && Keyboard.Modifiers == ModifierKeys.Control && sender is ListView)
            {
                var list = sender as ListView;

                StringBuilder b = new StringBuilder();
                foreach (var listItem in list.SelectedItems)
                {
                    b.AppendLine(listItem.ToString());
                }
                Clipboard.SetText(b.ToString());
            }
        }
    }
}

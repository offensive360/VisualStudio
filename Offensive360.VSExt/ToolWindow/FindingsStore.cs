using System;
using System.Collections.ObjectModel;
using System.ComponentModel;

namespace Offensive360.VSExt.ToolWindow
{
    /// <summary>
    /// Observable row used by the Offensive 360 findings DataGrid.
    /// Kept as a plain POCO with INotifyPropertyChanged for WPF binding.
    /// </summary>
    public class FindingRow : INotifyPropertyChanged
    {
        public string Severity { get; set; }
        public string Title { get; set; }
        public string File { get; set; }
        public int Line { get; set; }
        public int Column { get; set; }
        /// <summary>Absolute file path used for double-click navigation.</summary>
        public string AbsoluteFilePath { get; set; }
        public string Description { get; set; }
        public string Recommendation { get; set; }
        public string References { get; set; }
        public string CodeSnippet { get; set; }

        /// <summary>Ordering key for severity column: 0=Critical, 1=High, 2=Medium, 3=Low.</summary>
        public int SeverityOrder
        {
            get
            {
                switch ((Severity ?? "").ToUpperInvariant())
                {
                    case "CRITICAL": return 0;
                    case "HIGH": return 1;
                    case "MEDIUM": return 2;
                    case "LOW": return 3;
                    default: return 99;
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
    }

    /// <summary>
    /// Single process-wide store of the current scan's findings.
    /// The scan flow calls Replace() when a new scan completes; the tool window
    /// binds its DataGrid to Rows and updates automatically.
    /// </summary>
    public static class FindingsStore
    {
        public static ObservableCollection<FindingRow> Rows { get; } = new ObservableCollection<FindingRow>();

        /// <summary>Counter so the panel header shows "O360: 94 findings (Critical 23, High 28, ...)".</summary>
        public static int Critical { get; private set; }
        public static int High { get; private set; }
        public static int Medium { get; private set; }
        public static int Low { get; private set; }

        /// <summary>Raised on the UI thread after Replace() so the tool window can refresh its header label.</summary>
        public static event EventHandler Updated;

        public static void Replace(System.Collections.Generic.IEnumerable<FindingRow> newRows)
        {
            Rows.Clear();
            Critical = High = Medium = Low = 0;
            if (newRows != null)
            {
                foreach (var r in newRows)
                {
                    Rows.Add(r);
                    switch ((r.Severity ?? "").ToUpperInvariant())
                    {
                        case "CRITICAL": Critical++; break;
                        case "HIGH": High++; break;
                        case "MEDIUM": Medium++; break;
                        case "LOW": Low++; break;
                    }
                }
            }
            Updated?.Invoke(null, EventArgs.Empty);
        }

        /// <summary>
        /// Severity of the finding shown at this place in the current scan, or null when there is no such row.
        /// Used by the details window so that it shows the severity the server reported.
        /// </summary>
        public static string SeverityFor(string errorText, string document, int oneBasedLine)
        {
            return RowFor(errorText, document, oneBasedLine)?.Severity;
        }

        /// <summary>
        /// The finding of the current scan shown at this place (same file name and line, title contained in the
        /// Error List text), or null. When the title does not match, a single finding on that line is returned.
        /// </summary>
        public static FindingRow RowFor(string errorText, string document, int oneBasedLine)
        {
            string name = null;
            try { name = string.IsNullOrEmpty(document) ? null : System.IO.Path.GetFileName(document); } catch { }
            FindingRow byPlace = null;
            int placeCount = 0;
            foreach (var r in Rows)
            {
                if (r.Line != oneBasedLine) continue;
                if (name != null)
                {
                    var rowFile = r.AbsoluteFilePath ?? r.File ?? "";
                    string rowName;
                    try { rowName = System.IO.Path.GetFileName(rowFile); } catch { rowName = rowFile; }
                    if (!string.Equals(rowName, name, StringComparison.OrdinalIgnoreCase)) continue;
                }
                if (!string.IsNullOrEmpty(errorText) && !string.IsNullOrEmpty(r.Title) &&
                    errorText.IndexOf(r.Title, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return r;
                }
                byPlace = r;
                placeCount++;
            }
            return placeCount == 1 ? byPlace : null;
        }

        /// <summary>Removes one finding (after it was suppressed) and refreshes the counters.</summary>
        public static void Remove(FindingRow row)
        {
            if (row == null || !Rows.Remove(row)) return;
            switch ((row.Severity ?? "").ToUpperInvariant())
            {
                case "CRITICAL": if (Critical > 0) Critical--; break;
                case "HIGH": if (High > 0) High--; break;
                case "MEDIUM": if (Medium > 0) Medium--; break;
                case "LOW": if (Low > 0) Low--; break;
            }
            Updated?.Invoke(null, EventArgs.Empty);
        }

        public static void Clear()
        {
            Rows.Clear();
            Critical = High = Medium = Low = 0;
            Updated?.Invoke(null, EventArgs.Empty);
        }
    }
}

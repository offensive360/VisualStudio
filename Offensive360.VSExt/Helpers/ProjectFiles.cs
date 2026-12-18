using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

namespace Offensive360.VSExt.Helpers
{
    /// <summary>
    /// Lists the files of a folder that is packed for a scan.
    ///
    /// Links are never followed and never listed: a symbolic link, a junction or a mount point
    /// inside the folder is left out together with everything behind it. The walk therefore
    /// stays inside the folder, and no file from another place can reach the upload.
    /// </summary>
    internal static class ProjectFiles
    {
        // A reparse point whose tag has this bit set stands for another file or folder
        // (symbolic link, junction, mount point). Other reparse points, such as OneDrive
        // placeholders, are ordinary files and folders and are listed.
        private const uint NameSurrogateBit = 0x20000000;

        private static readonly IntPtr InvalidHandle = new IntPtr(-1);

        /// <summary>
        /// The files below <paramref name="folderPath"/> at any depth, as the paths
        /// Directory.EnumerateFiles returns them, without links and what lies behind them.
        /// </summary>
        public static IEnumerable<string> Enumerate(string folderPath)
        {
            var pending = new Stack<string>();
            pending.Push(folderPath);

            while (pending.Count > 0)
            {
                var folder = pending.Pop();

                foreach (var file in Directory.EnumerateFiles(folder))
                {
                    if (!IsLink(file)) yield return file;
                }

                var subFolders = new List<string>();
                foreach (var subFolder in Directory.EnumerateDirectories(folder))
                {
                    if (!IsLink(subFolder)) subFolders.Add(subFolder);
                }
                for (var i = subFolders.Count - 1; i >= 0; i--) pending.Push(subFolders[i]);
            }
        }

        /// <summary>
        /// True for a symbolic link, a junction or a mount point. A path that cannot be examined
        /// counts as a link, so that it is left out.
        /// </summary>
        public static bool IsLink(string path)
        {
            try
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0) return false;

                WIN32_FIND_DATA data;
                var handle = FindFirstFile(ExtendedPath(path), out data);
                if (handle == InvalidHandle) return true;
                FindClose(handle);

                return (data.dwReserved0 & NameSurrogateBit) != 0;
            }
            catch
            {
                return true;
            }
        }

        // The full path in the form that is not limited to 260 characters.
        private static string ExtendedPath(string path)
        {
            var full = Path.GetFullPath(path).TrimEnd('\\');
            if (full.StartsWith(@"\\?\", StringComparison.Ordinal)) return full;
            if (full.StartsWith(@"\\", StringComparison.Ordinal)) return @"\\?\UNC\" + full.Substring(2);
            return @"\\?\" + full;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFile(string lpFileName, out WIN32_FIND_DATA lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr hFindFile);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATA
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0; // the reparse tag when the entry is a reparse point
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }
    }
}

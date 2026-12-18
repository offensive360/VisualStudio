using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Text;

namespace Offensive360.VSExt.Tests
{
    /// <summary>
    /// A solution is packed without its links: neither a symbolic link or junction nor anything
    /// behind it may reach the archive that is uploaded for a scan, and no hash is taken of it.
    ///
    /// The tests run the packing code of the built extension. Build the extension first; its
    /// assembly is looked up in Offensive360.VSExt\bin\Release and \Debug next to this project,
    /// or at the path in the environment variable O360_VSEXT_DLL (this also allows a run against
    /// the assembly of an earlier release).
    ///
    /// Symbolic links need an elevated prompt or Developer Mode; without that the tests that need
    /// one are reported as inconclusive. Junctions need no special rights.
    /// </summary>
    [TestClass]
    public class PackingLinkTests
    {
        private const string OutsideFileText = "OUTSIDE-FILE-TEXT-5f1c2a";
        private const string OutsideDirText = "OUTSIDE-DIR-TEXT-9d3e7b";
        private static readonly string[] NormalFiles = { "App.cs", "src/Util.cs" };

        private static Assembly extension;

        private string baseFolder;
        private string solution;
        private string outside;

        [TestInitialize]
        public void CreateFolders()
        {
            baseFolder = Path.Combine(Path.GetTempPath(), "o360-links-" + Guid.NewGuid().ToString("N"));
            solution = Path.Combine(baseFolder, "solution");
            outside = Path.Combine(baseFolder, "outside");
            Directory.CreateDirectory(Path.Combine(solution, "src"));
            Directory.CreateDirectory(Path.Combine(outside, "private-dir"));
            File.WriteAllText(Path.Combine(solution, "App.cs"), "class App {}\n");
            File.WriteAllText(Path.Combine(solution, "src", "Util.cs"), "class Util {}\n");
            File.WriteAllText(Path.Combine(outside, "private.txt"), OutsideFileText + "\n");
            File.WriteAllText(Path.Combine(outside, "private-dir", "key.txt"), OutsideDirText + "\n");
        }

        [TestCleanup]
        public void RemoveFolders()
        {
            try
            {
                if (baseFolder != null && Directory.Exists(baseFolder)) Directory.Delete(baseFolder, true);
            }
            catch
            {
                // a leftover folder in the temp directory does not fail the test
            }
        }

        [TestMethod]
        public void SolutionWithLinksIsPackedWithoutThem()
        {
            MakeSymbolicLink(Path.Combine(solution, "link-to-file.txt"), Path.Combine(outside, "private.txt"), false);
            MakeJunction(Path.Combine(solution, "link-to-dir"), Path.Combine(outside, "private-dir"));
            MakeSymbolicLink(Path.Combine(solution, "link-inside.cs"), Path.Combine(solution, "App.cs"), false);

            AssertOnlyTheNormalFiles();
        }

        [TestMethod]
        public void SymbolicLinkToFileOutsideIsNotPacked()
        {
            MakeSymbolicLink(Path.Combine(solution, "link-to-file.txt"), Path.Combine(outside, "private.txt"), false);

            AssertOnlyTheNormalFiles();
        }

        [TestMethod]
        public void SymbolicLinkToFolderOutsideIsNotFollowed()
        {
            MakeSymbolicLink(Path.Combine(solution, "link-to-dir"), Path.Combine(outside, "private-dir"), true);

            AssertOnlyTheNormalFiles();
        }

        [TestMethod]
        public void JunctionToFolderOutsideIsNotFollowed()
        {
            MakeJunction(Path.Combine(solution, "link-to-dir"), Path.Combine(outside, "private-dir"));

            AssertOnlyTheNormalFiles();
        }

        /// <summary>
        /// The full archive, the chunk archives and the hash list hold the two normal files, no entry
        /// for a link and nowhere the text of a file outside the solution.
        /// </summary>
        private void AssertOnlyTheNormalFiles()
        {
            var folder = solution + "\\";

            var archive = (string)Invoke("SastHelper", "ZipFolderToFile", folder);
            AssertArchives("ZipFolderToFile", new[] { archive });

            var chunks = ((IEnumerable<string>)Invoke("SastHelper", "ZipFolderToChunks", folder, 1L)).ToList();
            AssertArchives("ZipFolderToChunks", chunks);

            var hashes = (IDictionary<string, string>)Invoke("ScanCache", "ComputeFileHashes", folder);
            AssertNames("ComputeFileHashes", hashes.Keys.Select(k => k.Replace('\\', '/')));
        }

        private static void AssertArchives(string what, IEnumerable<string> archives)
        {
            var names = new List<string>();
            foreach (var path in archives)
            {
                try
                {
                    var raw = Encoding.GetEncoding(28591).GetString(File.ReadAllBytes(path));
                    Assert.IsFalse(raw.Contains(OutsideFileText) || raw.Contains(OutsideDirText),
                        what + ": the archive holds text of a file outside the solution");

                    using (var zip = ZipFile.OpenRead(path))
                    {
                        foreach (var entry in zip.Entries)
                        {
                            using (var reader = new StreamReader(entry.Open(), Encoding.UTF8))
                            {
                                var text = reader.ReadToEnd();
                                Assert.IsFalse(text.Contains(OutsideFileText) || text.Contains(OutsideDirText),
                                    what + ": entry " + entry.FullName + " holds text of a file outside the solution");
                            }
                            names.Add(entry.FullName);
                        }
                    }
                }
                finally
                {
                    try { File.Delete(path); } catch { }
                }
            }
            AssertNames(what, names);
        }

        private static void AssertNames(string what, IEnumerable<string> names)
        {
            var sorted = names.OrderBy(n => n, StringComparer.Ordinal).ToList();
            foreach (var name in sorted)
            {
                Assert.IsFalse(name.StartsWith("link-", StringComparison.Ordinal), what + ": there is an entry for a link: " + name);
            }
            Assert.AreEqual(string.Join(", ", NormalFiles), string.Join(", ", sorted), what + ": unexpected list of files");
        }

        /// <summary>Calls a static method of the extension, whatever its visibility.</summary>
        private static object Invoke(string typeName, string methodName, params object[] arguments)
        {
            var type = Extension().GetType("Offensive360.VSExt.Helpers." + typeName, true);
            var method = type.GetMethod(methodName, BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
            Assert.IsNotNull(method, typeName + "." + methodName + " was not found in the extension");
            try
            {
                return method.Invoke(null, arguments);
            }
            catch (TargetInvocationException e)
            {
                if (e.InnerException != null) ExceptionDispatchInfo.Capture(e.InnerException).Throw();
                throw;
            }
        }

        private static Assembly Extension()
        {
            if (extension != null) return extension;

            var path = FindExtension();
            if (path == null)
            {
                Assert.Inconclusive("Offensive360.VSExt.dll was not found. Build the extension first, or set O360_VSEXT_DLL to its path.");
            }
            extension = Assembly.LoadFrom(path);
            Console.WriteLine("Extension under test: " + path + " (" + extension.GetName().Version + ")");
            return extension;
        }

        private static string FindExtension()
        {
            var fromEnvironment = Environment.GetEnvironmentVariable("O360_VSEXT_DLL");
            if (!string.IsNullOrEmpty(fromEnvironment)) return File.Exists(fromEnvironment) ? fromEnvironment : null;

            // The test assembly lies in Offensive360.VSExt.Tests\bin\<configuration>\net472.
            var folder = AppDomain.CurrentDomain.BaseDirectory;
            for (var level = 0; level < 6 && !string.IsNullOrEmpty(folder); level++)
            {
                foreach (var configuration in new[] { "Release", "Debug" })
                {
                    var candidate = Path.Combine(folder, "Offensive360.VSExt", "bin", configuration, "Offensive360.VSExt.dll");
                    if (File.Exists(candidate)) return candidate;
                }
                folder = Path.GetDirectoryName(folder.TrimEnd('\\', '/'));
            }
            return null;
        }

        private static void MakeJunction(string link, string target)
        {
            if (!Mklink("/J \"" + link + "\" \"" + target + "\""))
            {
                Assert.Inconclusive("The junction could not be created: " + link);
            }
        }

        private static void MakeSymbolicLink(string link, string target, bool toFolder)
        {
            if (!Mklink((toFolder ? "/D " : "") + "\"" + link + "\" \"" + target + "\""))
            {
                Assert.Inconclusive("The symbolic link could not be created. Run the tests from an elevated prompt or turn on Developer Mode.");
            }
        }

        private static bool Mklink(string arguments)
        {
            var start = new ProcessStartInfo("cmd.exe", "/c mklink " + arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(start))
            {
                process.StandardOutput.ReadToEnd();
                process.StandardError.ReadToEnd();
                process.WaitForExit();
                return process.ExitCode == 0;
            }
        }
    }
}

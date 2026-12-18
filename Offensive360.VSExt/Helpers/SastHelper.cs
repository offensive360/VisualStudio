using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Newtonsoft.Json;
using Offensive360.VSExt.Properties;
using SAST.VSExt.Models;
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace Offensive360.VSExt.Helpers
{
    internal static class SastHelper
    {
        private const string projectScanMessagePrefix = "Offensive 360 project scanning";
        private const long MaxFileSizeBytes = 50L * 1024 * 1024; // 50 MB per-file limit
        private const int LargeProjectFileThreshold = 5000;

        // Auto-split threshold (v1.12.24): when the zip would exceed this size we split
        // the upload into multiple smaller zips, each scanned separately, and merge findings
        // client-side. Tuned so each chunk's compressed upload finishes well under the
        // 120 s gateway timeout that some networks put in front of the server.
        private const long AutoSplitZipThresholdBytes = 60L * 1024 * 1024;     // 60 MB compressed
        private const long AutoSplitBucketSourceBytes = 80L * 1024 * 1024;     // 80 MB raw per bucket

        private static bool _scanInProgress = false;
        private static string currentFilePath;
        private static string scanFileEndpoint = "/app/api/Project/scanProjectFile";
        private static string externalScanEndpoint = "/app/api/ExternalScan";
        private static string projectEndpoint = "/app/api/Project";

        /// <summary>
        /// Creates an HttpClientHandler that accepts self-signed certificates
        /// when the server uses HTTPS with a non-trusted CA.
        /// </summary>
        private static HttpClientHandler CreateHandler()
        {
            return new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true
            };
        }

        public static string IgnoreFilePath(string solutionPath)
        {
            var folderPath = $"{GetSolutionFolderPath(solutionPath)}\\.SASTO360";

            if(!Directory.Exists(folderPath))
            {
                var directory = Directory.CreateDirectory(folderPath);
                directory.Attributes = FileAttributes.Directory | FileAttributes.Hidden;
            }

            return $"{GetSolutionFolderPath(solutionPath)}\\.SASTO360\\sastIgnore";
        }

        public static string VulnerabilityIgnoreConfig(string filePath, int line, int column, string vulnerabilityTitle) => $"{filePath}__{line}:{column}__{vulnerabilityTitle}";

        /// <summary>
        /// The open solution (file or folder), set by the scan commands. The suppression list (.SASTO360\sastIgnore)
        /// is kept in its folder and entries are written relative to it, so that a suppression applies to solution,
        /// project and file scans alike.
        /// </summary>
        public static string IgnoreRootPath { get; set; }

        /// <summary>Suppression entries of the solution and, for older lists, of the scanned folder.</summary>
        private static string[] ReadIgnoreEntries(string scanPath)
        {
            var all = new List<string>();
            foreach (var owner in new[] { IgnoreRootPath, scanPath })
            {
                try
                {
                    if (string.IsNullOrEmpty(owner)) continue;
                    var file = IgnoreFilePath(owner);
                    if (File.Exists(file)) all.AddRange(File.ReadAllLines(file));
                }
                catch { }
            }
            return all.Distinct().ToArray();
        }

        /// <summary>Path of a file relative to the solution folder (lower case, forward slashes), or null when it lies elsewhere.</summary>
        public static string PathRelativeToIgnoreRoot(string absolutePath)
        {
            try
            {
                if (string.IsNullOrEmpty(IgnoreRootPath) || string.IsNullOrEmpty(absolutePath)) return null;
                var root = Path.GetFullPath(GetSolutionFolderPath(IgnoreRootPath)).TrimEnd('\\') + "\\";
                var abs = Path.GetFullPath(absolutePath);
                if (!abs.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return null;
                return abs.Substring(root.Length).Replace('\\', '/').ToLower();
            }
            catch { return null; }
        }

        /// <summary>
        /// True when the finding is in the suppression list. The entry is compared with the path relative to the
        /// solution folder and, for lists written by earlier versions, with the path as the server reported it.
        /// </summary>
        private static bool IsSuppressed(string[] entries, string scanPath, string serverPath, int line, int column, string title)
        {
            if (entries == null || entries.Length == 0) return false;
            if (entries.Contains(VulnerabilityIgnoreConfig(serverPath?.ToLower(), line, column, title))) return true;
            try
            {
                var rel = (serverPath ?? "").Replace('/', '\\').TrimStart('\\');
                var relToRoot = PathRelativeToIgnoreRoot(Path.Combine(GetSolutionFolderPath(scanPath), rel));
                return relToRoot != null && entries.Contains(VulnerabilityIgnoreConfig(relToRoot, line, column, title));
            }
            catch { return false; }
        }

        public static async Task ScanProjectAndShowVulnerabilitiesAsync(this ErrorListProvider _errorListProvider, IVsStatusbar statusBar, string solutionFilePath)
        {
            if (_scanInProgress)
            {
                throw new InvalidOperationException("A scan is already in progress. Please wait for it to complete.");
            }

            _scanInProgress = true;
            try
            {
                // Option D — fire-and-forget plugin-update check (silent if server lacks endpoint)
                try { PluginUpdateChecker.CheckAsync(); } catch { }

                try { Offensive360.VSExt.Helpers.O360Logger.Log($"ValidateSettings..."); } catch {}
                await ValidateSettingsAsync();
                try { Offensive360.VSExt.Helpers.O360Logger.Log($"Validation passed!"); } catch {}

                var solutionFolder = GetSolutionFolderPath(solutionFilePath);
                try { Offensive360.VSExt.Helpers.O360Logger.Log($"SolutionFolder: {solutionFolder}"); } catch {}

                // --- Incremental diff: compute on background thread to avoid UI freeze ---
                await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 1/5] Validating settings...");
                ScanCache.CachedScan cached = null;
                try { cached = ScanCache.Load(solutionFolder); } catch { cached = null; }

                await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 2/5] Checking for changes...");
                ScanCache.IncrementalDiff diff;
                try
                {
                    diff = await ScanCache.ComputeIncrementalDiffAsync(solutionFolder, cached);
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"Diff computed. HasChanges={diff.HasChanges} Changed={diff.ChangedRelativePaths.Count} Total={diff.CurrentHashes.Count}"); } catch {}
                }
                catch (Exception diffEx)
                {
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"ComputeIncrementalDiff FAILED: {diffEx.GetType().Name}: {diffEx.Message}"); } catch {}
                    // Fall back to full scan if diff fails
                    diff = new ScanCache.IncrementalDiff { HasChanges = true, ChangedRelativePaths = new System.Collections.Generic.List<string>(), DeletedRelativePaths = new System.Collections.Generic.List<string>(), CurrentHashes = new System.Collections.Generic.Dictionary<string, string>() };
                }

                if (!diff.HasChanges && cached != null && cached.Vulnerabilities != null && cached.Vulnerabilities.Count > 0)
                {
                    // No files changed AND cache has actual findings — use cached results
                    await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} — No changes detected, loading cached results...");

                    var ignoredCached = ReadIgnoreEntries(solutionFilePath);
                    foreach (var vulnerability in cached.Vulnerabilities)
                    {
                        var (lineNo, columnNo) = PopulateLineAndColumnNumber(vulnerability.LineNumber);
                        if (!IsSuppressed(ignoredCached, solutionFilePath, vulnerability.FilePath, lineNo, columnNo, vulnerability.Title))
                        {
                            Log(_errorListProvider, vulnerability);
                        }
                    }

                    currentFilePath = solutionFilePath;
                    _errorListProvider.Show();
                    _errorListProvider.ForceShowErrors();
                    await statusBar.HideProgressAsync();
                    return;
                }

                // Always full scan: incremental path was a regression — when only changed files
                // were uploaded, the server returned findings only for those files, and the result
                // overwrote the cache, dropping every other finding in the solution. The API has
                // no meaningful size limit (~2GB), so always uploading the full solution is correct.
                var totalCount = diff.CurrentHashes.Count;
                await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 3/5] Preparing {totalCount} files for full scan...");
                if (totalCount > LargeProjectFileThreshold)
                {
                    System.Diagnostics.Debug.WriteLine($"Offensive360: Large project detected ({totalCount} files). Scan may take longer.");
                }
                string zipPath = await Task.Run(() => ZipFolderToFile(solutionFolder));
                _tempZipPath = zipPath;
                try { Offensive360.VSExt.Helpers.O360Logger.Log($"Zip created: {zipPath} ({new FileInfo(zipPath).Length / 1024}KB)"); } catch {}

                var zipSizeMb = new FileInfo(zipPath).Length / (1024 * 1024);
                List<string> chunkZips = null;
                bool autoSplit = new FileInfo(zipPath).Length > AutoSplitZipThresholdBytes;
                if (autoSplit)
                {
                    // Single zip would likely time out at the gateway. Build N smaller zips
                    // and scan each separately, merging findings client-side.
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"Auto-split engaged: single zip is {zipSizeMb}MB > {AutoSplitZipThresholdBytes / (1024*1024)}MB threshold — switching to chunked upload"); } catch {}
                    await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 3/5] Large project ({zipSizeMb}MB) — splitting into chunks for upload...");
                    chunkZips = await Task.Run(() => ZipFolderToChunks(solutionFolder, AutoSplitBucketSourceBytes));
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"Auto-split: built {chunkZips.Count} chunk zips, total {(chunkZips.Sum(z => new FileInfo(z).Length)) / (1024*1024)}MB"); } catch {}
                }
                else if (zipSizeMb > 200)
                {
                    await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 3/5] Large upload ({zipSizeMb}MB) — this may take several minutes...");
                    System.Diagnostics.Debug.WriteLine($"Offensive360: Large zip file ({zipSizeMb}MB). Upload may take longer.");
                }

                // Solution name (used for dashboard project lookup and as the temp-scan name).
                var solutionBaseName = solutionFolder.TrimEnd('\\', '/').Split('\\').Last() ?? "project";
                var projectName = solutionBaseName?.Length > 13 ? solutionBaseName.Substring(0, 13) : solutionBaseName;
                projectName = $"{projectName}_{Guid.NewGuid()}";

                ScanResponse scanResponse = null;

                // === DASHBOARD-FIRST LOOKUP (v1.12.13) ===
                // Try to find an existing dashboard project that matches the solution name.
                // If found, read its canonical findings from /LangaugeScanResult (the same
                // endpoint the dashboard UI reads). Plugin display = dashboard display,
                // byte-for-byte, no scan/upload needed. Any plugin-triggered scans fall back
                // to a TEMPORARY scan with keepInvisibleAndDeletePostScan=True so nothing
                // persists on the server.
                try
                {
                    await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Looking up dashboard project...");
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-first: looking up '{solutionBaseName}' in /Project"); } catch {}
                    var dashProjectId = await FindMatchingDashboardProjectAsync(solutionBaseName);
                    if (!string.IsNullOrEmpty(dashProjectId))
                    {
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-first: matched projectId={dashProjectId}, fetching findings"); } catch {}
                        await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Reading dashboard findings...");
                        scanResponse = await FetchLangResultsAsync(dashProjectId);
                        var dashCount = scanResponse?.Vulnerabilities?.Count() ?? 0;
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-first: got {dashCount} canonical findings (matches dashboard exactly)"); } catch {}
                    }
                    else
                    {
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-first: no matching project, will run temporary scan"); } catch {}
                    }
                }
                catch (Exception dashEx)
                {
                    // Server may not have granted External tokens read access yet, OR the server
                    // is in license lock. Fall through to temporary scan (zero regression).
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-first lookup failed ({dashEx.GetType().Name}: {dashEx.Message}) — will run temporary scan"); } catch {}
                    // If it's a license lock, surface that clearly to the user instead of a scan error.
                    var msg = dashEx.Message ?? "";
                    if (msg.IndexOf("LICENSE_REQUIRED", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        throw new HttpRequestException(
                            "The Offensive 360 server is locked due to a license issue and is rejecting all requests. " +
                            "Please contact your Offensive 360 administrator to reactivate the license. " +
                            "Once reactivated, scans will resume automatically.");
                    }
                }

                // === AUTO-SPLIT EXTERNALSCAN PATH (v1.12.24) ===
                // When the full zip is too big for a single gateway-bounded request, we
                // upload N smaller chunks via ExternalScan and merge findings. This bypasses
                // both scanProjectFile (which 403s for External tokens) and the dashboard-match
                // step (each chunk creates an ephemeral temp project with KeepInvisibleAndDeletePostScan=True).
                if (scanResponse == null && autoSplit && chunkZips != null && chunkZips.Count > 0)
                {
                    var extEndpoint = $"{Settings.Default.BaseUrl.TrimEnd('/')}{externalScanEndpoint}";
                    var mergedVulns = new List<VulnerabilityResponse>();
                    int chunkIdx = 0;
                    int chunkTotal = chunkZips.Count;
                    string firstProjectId = null;
                    foreach (var cz in chunkZips)
                    {
                        chunkIdx++;
                        var cSizeKb = new FileInfo(cz).Length / 1024;
                        await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Scanning chunk {chunkIdx}/{chunkTotal} ({cSizeKb} KB)...");
                        // Server enforces Name<=50 chars. solutionBaseName(<=13) + "_" + Guid(36) is
                        // already 50; appending "_cNN" overflows. Build a compact, unique chunk name.
                        var shortBase = (solutionBaseName ?? "scan");
                        if (shortBase.Length > 8) shortBase = shortBase.Substring(0, 8);
                        var shortGuid = Guid.NewGuid().ToString("N").Substring(0, 12);
                        var chunkProjectName = $"{shortBase}_c{chunkIdx:D2}_{shortGuid}"; // <= 25 chars
                        // Per-chunk retry budget mirrors the single-shot path: 6 attempts with backoff.
                        int[] backoff = { 0, 15, 30, 60, 120, 240 };
                        const int maxRetries = 6;
                        int code = 0; string body = null;
                        for (int attempt = 1; attempt <= maxRetries; attempt++)
                        {
                            if (attempt > 1)
                            {
                                var w = attempt - 1 < backoff.Length ? backoff[attempt - 1] : 240;
                                await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Chunk {chunkIdx}/{chunkTotal} retry {attempt}/{maxRetries} after {w}s...");
                                await Task.Delay(w * 1000);
                            }
                            (code, body) = await PostScanViaCurl(extEndpoint, Settings.Default.AccessToken, cz, chunkProjectName);
                            if (code >= 200 && code < 300) break;
                            // Non-retryable: transport failure, auth, payload-too-large, or any 4xx that
                            // means "this request will never succeed" (400 bad request, 404 not found, 422
                            // validation). Retrying these just wastes time on big projects.
                            if (code == 0 || code == 401 || code == 403 || code == 413 ||
                                (code >= 400 && code < 500 && code != 408 && code != 429)) break;
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"[chunk {chunkIdx}/{chunkTotal}] HTTP {code} attempt {attempt}/{maxRetries}"); } catch {}
                        }
                        if (code < 200 || code >= 300)
                        {
                            var bodyPreview = string.IsNullOrEmpty(body) ? "(no body)" : (body.Length > 300 ? body.Substring(0, 300) + "..." : body);
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"[chunk {chunkIdx}/{chunkTotal}] FAILED HTTP {code} — body: {bodyPreview}"); } catch {}
                            continue;
                        }
                        try
                        {
                            var resp = JsonConvert.DeserializeObject<ScanResponse>(body);
                            if (resp?.Vulnerabilities != null) mergedVulns.AddRange(resp.Vulnerabilities);
                            if (firstProjectId == null)
                            {
                                try { firstProjectId = Newtonsoft.Json.Linq.JObject.Parse(body).Value<string>("projectId"); } catch { }
                            }
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"[chunk {chunkIdx}/{chunkTotal}] OK — {resp?.Vulnerabilities?.Count() ?? 0} findings (running total {mergedVulns.Count})"); } catch {}
                        }
                        catch (Exception parseEx)
                        {
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"[chunk {chunkIdx}/{chunkTotal}] parse error: {parseEx.Message}"); } catch {}
                        }
                    }

                    scanResponse = new ScanResponse
                    {
                        Vulnerabilities = mergedVulns,
                        TotalVulnerabilities = mergedVulns.Count
                    };
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"[chunked] merged {mergedVulns.Count} findings from {chunkTotal} chunks"); } catch {}

                    // Best-effort cleanup of the per-chunk temp zips
                    foreach (var cz in chunkZips) { try { File.Delete(cz); } catch { } }
                }

                // If we got canonical dashboard findings above, skip the scan entirely.
                // Otherwise run a TEMPORARY scan (auto-deletes on the server, no trace).
                if (scanResponse == null) try
                {
                    await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Uploading ({(new FileInfo(zipPath).Length / 1024):N0} KB)...");
                    var scanEndpoint = $"{Settings.Default.BaseUrl.TrimEnd('/')}{scanFileEndpoint}";
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"No dashboard match — running temporary scan via scanProjectFile: {scanEndpoint}"); } catch {}
                    var (httpCode, projectIdStr) = await PostScanViaCurl(scanEndpoint, Settings.Default.AccessToken, zipPath, projectName);
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"scanProjectFile returned HTTP {httpCode}"); } catch {}

                    if (httpCode == 0)
                    {
                        throw new HttpRequestException("Cannot connect to the server. Check your endpoint URL and network connection.");
                    }
                    if (httpCode == 401)
                    {
                        throw new UnauthorizedAccessException(
                            "Your access token is invalid or expired (HTTP 401).\n\n" +
                            "Please ask your O360 administrator to generate a new token from:\n" +
                            "Dashboard > Settings > Token\n\n" +
                            "Then update it in Tools > Options > Offensive360.");
                    }
                    if (httpCode == 403)
                    {
                        // External token — fall back to ExternalScan
                        throw new SastHttpException(HttpStatusCode.Forbidden, "Server returned 403");
                    }
                    if (httpCode == 413)
                    {
                        throw new HttpRequestException(
                            "Upload too large (HTTP 413). The server has a maximum upload size limit.\n\n" +
                            "Options:\n" +
                            "• Ask your Offensive 360 administrator to increase the server-side upload size limit\n" +
                            "• Scan a smaller subset of files (individual folders instead of whole solution)");
                    }
                    if (httpCode < 200 || httpCode >= 300)
                    {
                        throw new HttpRequestException($"Server returned HTTP {httpCode}. Check your endpoint URL and access token.");
                    }

                    projectIdStr = projectIdStr?.Trim().Trim('"');
                    scanResponse = await WaitForScanAndFetchResultsAsync(statusBar, projectIdStr, projectScanMessagePrefix);
                    await DeleteProjectAsync(projectIdStr);
                }
                catch (SastHttpException ex) when (ex.StatusCode == HttpStatusCode.Forbidden)
                {
                    // scanProjectFile returned 403 — External token, use ExternalScan with retry
                    var extEndpoint = $"{Settings.Default.BaseUrl.TrimEnd('/')}{externalScanEndpoint}";
                    string extBody = null;
                    int extHttpCode = 0;
                    // Retry budget tuned for slow backends + nginx gateway timeouts (502/504):
                    // 6 attempts with exponential backoff 15s, 30s, 60s, 120s, 240s — total ~8 min of
                    // recovery time on top of curl's own 4h --max-time per attempt.
                    const int maxRetries = 6;
                    int[] backoffSeconds = { 0, 15, 30, 60, 120, 240 };
                    for (int attempt = 1; attempt <= maxRetries; attempt++)
                    {
                        if (attempt > 1)
                        {
                            var waitSec = attempt - 1 < backoffSeconds.Length ? backoffSeconds[attempt - 1] : 240;
                            await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Server busy (HTTP {extHttpCode}) — waiting {waitSec}s before retry {attempt}/{maxRetries}...");
                            await Task.Delay(waitSec * 1000);
                        }
                        else
                        {
                            await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 4/5] Scanning (ExternalScan)...");
                        }
                        (extHttpCode, extBody) = await PostScanViaCurl(extEndpoint, Settings.Default.AccessToken, zipPath, projectName);
                        if (extHttpCode >= 200 && extHttpCode < 300) break; // success
                        if (extHttpCode == 0 || extHttpCode == 401 || extHttpCode == 403) break; // non-retryable
                        // 5xx → retry (including 502 Bad Gateway, 503 Service Unavailable, 504 Gateway Timeout)
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($"ExternalScan HTTP {extHttpCode} on attempt {attempt}/{maxRetries}, will retry with longer backoff"); } catch {}
                    }

                    if (extHttpCode == 0)
                    {
                        // All transport attempts (curl, .NET HttpClient, Python) returned 0.
                        // Include the body which carries the underlying error from whichever
                        // attempt got closest (SSL handshake failure, connect timeout, etc.)
                        var detail = string.IsNullOrWhiteSpace(extBody) ? "No diagnostic details available." : extBody;
                        if (detail.Length > 400) detail = detail.Substring(0, 400) + "...";
                        throw new HttpRequestException(
                            $"Could not reach the Offensive 360 server after {maxRetries} attempts with multiple upload methods (curl, .NET HttpClient, Python).\n\n" +
                            $"Underlying error: {detail}\n\n" +
                            "Things to check:\n" +
                            "• Is the server URL reachable from this machine? (try it in a browser)\n" +
                            "• Does the corporate proxy / firewall allow HTTPS to the Offensive 360 server?\n" +
                            "• Is the server's TLS configuration compatible (TLS 1.2+)?\n" +
                            $"• See {O360Logger.GetLogPath()} for the full diagnostic log.");
                    }
                    if (extHttpCode == 401 || extHttpCode == 403)
                    {
                        // License-lock detection: server returns "LICENSE_REQUIRED" body when
                        // its license enforcement layer rejects the request. Surface this as
                        // a clear, vendor-neutral message instead of misattributing to the token.
                        if (!string.IsNullOrEmpty(extBody) && extBody.IndexOf("LICENSE_REQUIRED", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            throw new HttpRequestException(
                                "The Offensive 360 server is locked due to a license issue and is rejecting all requests.\n\n" +
                                "Server response: " + (extBody.Length > 300 ? extBody.Substring(0, 300) + "..." : extBody) + "\n\n" +
                                "Please contact your Offensive 360 administrator to reactivate the license. " +
                                "Once the license is reactivated, scans will resume automatically.");
                        }
                        throw new UnauthorizedAccessException(
                            "Your access token is invalid or expired (HTTP " + extHttpCode + ").\n\n" +
                            "Please ask your Offensive 360 administrator to generate a new token, " +
                            "then update it in Tools > Options > Offensive360.");
                    }
                    if (extHttpCode == 502 || extHttpCode == 503 || extHttpCode == 504)
                    {
                        // Gateway errors — backend is too slow or briefly unavailable. This is
                        // NOT a plugin config issue, so don't tell the user to check their settings.
                        var name = extHttpCode == 502 ? "Bad Gateway" : extHttpCode == 503 ? "Service Unavailable" : "Gateway Timeout";
                        throw new HttpRequestException(
                            $"The Offensive 360 server is taking too long to respond (HTTP {extHttpCode} {name}) after {maxRetries} attempts over several minutes.\n\n" +
                            "This usually means the backend is under heavy load or your project is very large. " +
                            "Wait a few minutes and try again. If the problem persists, contact your Offensive 360 administrator — they may need to increase the server-side proxy timeout.");
                    }
                    if (extHttpCode >= 500)
                    {
                        throw new HttpRequestException($"The Offensive 360 server returned HTTP {extHttpCode} after {maxRetries} attempts. Wait a few minutes and try again; if the problem persists, contact your Offensive 360 administrator.");
                    }
                    if (extHttpCode < 200 || extHttpCode >= 300)
                    {
                        throw new HttpRequestException($"Server returned HTTP {extHttpCode}. Check your endpoint URL and access token.");
                    }

                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"ExternalScan HTTP {extHttpCode}, body length={extBody?.Length ?? 0}"); } catch {}
                    scanResponse = JsonConvert.DeserializeObject<ScanResponse>(extBody);
                    var vulnCount = scanResponse?.Vulnerabilities?.Count() ?? 0;
                    var serverTotal = scanResponse?.TotalVulnerabilities;
                    try { O360Logger.Log($"Deserialized: array={vulnCount}, totalVulnerabilities={(serverTotal?.ToString() ?? "(not present)")}"); } catch {}
                    if (serverTotal.HasValue && serverTotal.Value != vulnCount)
                    {
                        // Should never happen with the 2026-04-08 backend update, but log loudly if it does
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($"WARN: server reported totalVulnerabilities={serverTotal.Value} but array has {vulnCount} items — using server total as canonical"); } catch {}
                    }
                    if (scanResponse?.Vulnerabilities == null)
                    {
                        scanResponse = new ScanResponse { Vulnerabilities = new List<VulnerabilityResponse>() };
                    }

                    // Extract projectId from the ExternalScan response.
                    string dashboardProjectId = null;
                    try
                    {
                        var extJson = Newtonsoft.Json.Linq.JObject.Parse(extBody);
                        dashboardProjectId = extJson.Value<string>("projectId");
                    }
                    catch { }

                    // DASHBOARD-MATCH MODE (v1.12.13):
                    // After ExternalScan creates/updates the dashboard project, try to
                    // fetch the canonical findings from /LangaugeScanResult — the SAME
                    // endpoint the dashboard UI reads. This guarantees plugin display
                    // is byte-identical to the dashboard for the same project. If the
                    // server hasn't granted External tokens read access yet, this returns
                    // 403 and we silently fall back to the inline ExternalScan response
                    // (zero regression for current customers).
                    if (!string.IsNullOrEmpty(dashboardProjectId))
                    {
                        try
                        {
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-match: fetching /LangaugeScanResult for projectId={dashboardProjectId}"); } catch {}
                            var canonical = await FetchLangResultsAsync(dashboardProjectId);
                            var canonicalCount = canonical?.Vulnerabilities?.Count() ?? 0;
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-match: got {canonicalCount} canonical findings"); } catch {}
                            if (canonical?.Vulnerabilities != null && canonicalCount > 0)
                            {
                                // Replace the inline ExternalScan response with the canonical
                                // dashboard findings. Plugin display will now match dashboard 1:1.
                                scanResponse = canonical;
                                if (scanResponse.TotalVulnerabilities == null)
                                    scanResponse.TotalVulnerabilities = canonicalCount;
                            }
                        }
                        catch (Exception langEx)
                        {
                            // Likely 403 (server change not deployed yet) or LICENSE_REQUIRED.
                            // Fall back to the inline ExternalScan response — no regression.
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"Dashboard-match unavailable ({langEx.GetType().Name}: {langEx.Message}) — using inline ExternalScan results"); } catch {}
                        }

                        // NOTE: do NOT delete the project anymore — we want it to persist
                        // on the dashboard so re-scans return the same projectId and the
                        // findings match across plugin and dashboard.
                    }
                }
                finally
                {
                    try { if (zipPath != null && File.Exists(zipPath)) File.Delete(zipPath); } catch { }
                }

                // Always use full scan results — incremental merging caused duplicate counts
                // because server file paths don't reliably match local relative paths.
                // Each scan returns the complete set for the uploaded files; no merging needed.
                await statusBar.ShowProgressAsync($"{projectScanMessagePrefix} [Step 5/5] Processing results...");
                try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] Processing results..."); } catch {}

                // RECONCILIATION: wipe BOTH UIs (Error List + O360 tool window) before
                // we start populating. Guarantees no stale rows from a prior scan can
                // bleed through if this scan completes but the clear was missed (e.g.
                // scan triggered twice rapidly, or a prior populate partially failed).
                try { _errorListProvider.Tasks.Clear(); } catch { }
                try { Offensive360.VSExt.ToolWindow.FindingsStore.Clear(); } catch { }

                var finalVulnerabilities = scanResponse.Vulnerabilities?.ToList() ?? new List<VulnerabilityResponse>();
                try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] finalVulnerabilities.Count={finalVulnerabilities.Count}"); } catch {}

                // Save merged results + current hashes + server's canonical total to cache (non-fatal)
                try
                {
                    ScanCache.Save(solutionFolder, finalVulnerabilities, diff.CurrentHashes, scanResponse?.TotalVulnerabilities);
                    try { O360Logger.Log($"[Step 5] ScanCache.Save OK (serverTotal={(scanResponse?.TotalVulnerabilities?.ToString() ?? "n/a")})"); } catch {}
                }
                catch (Exception cacheEx)
                {
                    // Cache save failure must never break display of results
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] ScanCache.Save WARN: {cacheEx.GetType().Name}: {cacheEx.Message}"); } catch {}
                }

                string[] ignoredVulnerabilities;
                try
                {
                    ignoredVulnerabilities = ReadIgnoreEntries(solutionFilePath);
                }
                catch
                {
                    ignoredVulnerabilities = new string[0];
                }

                // Render every finding the server returned — NO client-side dedup,
                // NO silent skipping. Hard guarantee: UI finding count == server
                // response count. Any drift is a bug and must be caught by the
                // reconciliation assertion below.
                //
                // History:
                //  - v1.12.7 and earlier did file+line dedup (165/166 bug)
                //  - v1.12.8 removed dedup (fix)
                //  - v1.12.11 removes the "skip if no description AND no file" filter
                //    too. If a finding has no content, we still render it as a
                //    placeholder row so the displayed count is always exactly the
                //    server's totalVulnerabilities.
                var toolWindowRows = new List<Offensive360.VSExt.ToolWindow.FindingRow>();
                int serverTotalForAssert = scanResponse?.TotalVulnerabilities ?? finalVulnerabilities.Count;
                int suppressedByIgnore = 0;
                try
                {
                    int rendered = 0;
                    foreach (var vulnerability in finalVulnerabilities)
                    {
                        var (lineNo, columnNo) = PopulateLineAndColumnNumber(vulnerability.LineNumber);

                        // Suppression (the user's ignore list) is the ONLY reason we drop a
                        // finding from display. All other findings are rendered unconditionally.
                        if (IsSuppressed(ignoredVulnerabilities, solutionFilePath, vulnerability.FilePath, lineNo, columnNo, vulnerability.Title))
                        {
                            suppressedByIgnore++;
                            continue;
                        }

                        try { Log(_errorListProvider, vulnerability); rendered++; }
                        catch (Exception logEx)
                        {
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] Log finding skipped: {logEx.GetType().Name}: {logEx.Message}"); } catch {}
                        }

                        // Also append to the dedicated Offensive 360 tool window.
                        try
                        {
                            var absFile = ResolveAbsoluteFilePath(solutionFolder, vulnerability.FilePath, vulnerability.FileName);
                            var description = vulnerability.Vulnerability ?? "(no description provided by server)";
                            if (!string.IsNullOrWhiteSpace(vulnerability.Effect))
                                description += "\n\nImpact: " + vulnerability.Effect;
                            // The server's codeSnippet for hardcoded-secret findings is
                            // sometimes just the literal value (e.g. "AKIAIO..."), which
                            // doesn't match the source line at File:Line and confuses
                            // users ("line and code is different"). Prefer the actual
                            // file line, fall back to the server snippet if we can't
                            // read the file.
                            var serverSnippet = TryDecodeBase64CodeSnippet(vulnerability.CodeSnippet);
                            var fileSnippet = ReadFileLineSafe(absFile, lineNo);
                            var snippetForRow = !string.IsNullOrWhiteSpace(fileSnippet) ? fileSnippet : serverSnippet;
                            toolWindowRows.Add(new Offensive360.VSExt.ToolWindow.FindingRow
                            {
                                Severity = NormalizeRiskLevel(vulnerability.RiskLevel),
                                Title = string.IsNullOrWhiteSpace(vulnerability.Title) ? "(untitled finding)" : vulnerability.Title,
                                File = !string.IsNullOrWhiteSpace(vulnerability.FileName)
                                    ? vulnerability.FileName
                                    : (!string.IsNullOrWhiteSpace(vulnerability.FilePath) ? System.IO.Path.GetFileName(vulnerability.FilePath) : "(unknown file)"),
                                Line = lineNo,
                                Column = columnNo,
                                AbsoluteFilePath = absFile,
                                Description = description,
                                Recommendation = vulnerability.Recommendation ?? "",
                                References = vulnerability.References ?? "",
                                CodeSnippet = snippetForRow
                            });
                        }
                        catch (Exception rowEx)
                        {
                            // Even if mapping fails, still add a minimal placeholder so count stays accurate.
                            try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] Row map failed ({rowEx.GetType().Name}: {rowEx.Message}) — adding placeholder"); } catch {}
                            toolWindowRows.Add(new Offensive360.VSExt.ToolWindow.FindingRow
                            {
                                Severity = "MEDIUM",
                                Title = "(failed to render finding)",
                                File = "?",
                                Line = 0,
                                Description = rowEx.Message ?? ""
                            });
                        }
                    }

                    // --- RECONCILIATION ASSERTION ---
                    // The tool window row count MUST equal (server total - suppressed by ignore list).
                    // If it doesn't, log a loud warning so we catch silent drift in field reports.
                    int expected = serverTotalForAssert - suppressedByIgnore;
                    if (toolWindowRows.Count != expected)
                    {
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] RECONCILE WARN: expected {expected} rows (server {serverTotalForAssert} - {suppressedByIgnore} suppressed) but rendered {toolWindowRows.Count}"); } catch {}
                    }
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] Rendered {rendered} to Error List + {toolWindowRows.Count} to O360 tool window (server total={serverTotalForAssert}, suppressed={suppressedByIgnore})"); } catch {}
                }
                catch (Exception renderEx)
                {
                    try { Offensive360.VSExt.Helpers.O360Logger.Log($"[Step 5] Render loop FAILED: {renderEx.GetType().Name}: {renderEx.Message}\n{renderEx.StackTrace}"); } catch {}
                }

                // Push into the dedicated tool window store (UI thread) and open the window.
                try
                {
                    await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                    // Most severe first, then by file and line, so the list reads the same way in every scan.
                    Offensive360.VSExt.ToolWindow.FindingsStore.Replace(toolWindowRows.OrderBy(r => r.SeverityOrder).ThenBy(r => r.File, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Line).ToList());
                    try
                    {
                        if (Package.GetGlobalService(typeof(SVsShell)) is IVsShell shell)
                        {
                            // Best-effort show of the tool window — uses the already-registered
                            // ProvideToolWindow attribute. Failure here is non-fatal.
                            var package = Offensive360.VSExt.Offensive360VSExtPackage.Instance;
                            if (package != null)
                            {
                                var window = package.FindToolWindow(typeof(Offensive360.VSExt.ToolWindow.FindingsToolWindow), 0, true);
                                if (window?.Frame is IVsWindowFrame frame)
                                {
                                    frame.Show();
                                }
                            }
                        }
                    }
                    catch { }
                }
                catch { }

                currentFilePath = solutionFilePath;
                _errorListProvider.Show();  // Keep Error List open too for back-compat
                _errorListProvider.ForceShowErrors();

                // --- Completion summary ---
                var displayedCount = _errorListProvider.Tasks.Count;
                var totalFound = finalVulnerabilities.Count;
                var suppressedCount = totalFound - displayedCount;
                var summaryParts = new List<string>();

                // Count by severity
                var critical = finalVulnerabilities.Count(v => NormalizeRiskLevel(v.RiskLevel) == "CRITICAL");
                var high = finalVulnerabilities.Count(v => NormalizeRiskLevel(v.RiskLevel) == "HIGH");
                var medium = finalVulnerabilities.Count(v => NormalizeRiskLevel(v.RiskLevel) == "MEDIUM");
                var low = finalVulnerabilities.Count(v => NormalizeRiskLevel(v.RiskLevel) == "LOW");

                if (critical > 0) summaryParts.Add($"{critical} Critical");
                if (high > 0) summaryParts.Add($"{high} High");
                if (medium > 0) summaryParts.Add($"{medium} Medium");
                if (low > 0) summaryParts.Add($"{low} Low");

                var severityBreakdown = summaryParts.Count > 0 ? string.Join(", ", summaryParts) : "none";
                var suppressedNote = suppressedCount > 0 ? $" ({suppressedCount} suppressed)" : "";

                await statusBar.ShowProgressAsync(
                    $"O360 Scan Complete — {displayedCount} vulnerabilities found: {severityBreakdown}{suppressedNote}");

                // Keep the summary visible for a few seconds, then clear
                await Task.Delay(5000);
                await statusBar.HideProgressAsync();
            }
            catch
            {
                await statusBar.HideProgressAsync();
                throw;
            }
            finally
            {
                _scanInProgress = false;
            }
        }
        
        public static void LogException(this ErrorListProvider _errorListProvider, string errorMessage, string fileName = "")
        {
            _errorListProvider.Tasks.Add(new ErrorTask()
            {
                ErrorCategory = TaskErrorCategory.Warning,
                Category = TaskCategory.CodeSense,
                Text = errorMessage,
                Document = fileName
            });
        }

        public static async Task ShowProgressAsync(this IVsStatusbar statusBar, string message)
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
            object icon = (short)Constants.SBAI_Build;
            statusBar.Animation(10, ref icon);

            int frozen;
            statusBar.IsFrozen(out frozen);
            if (frozen != 0)
            {
                statusBar.FreezeOutput(0);
            }
            statusBar.SetText(message);
            statusBar.FreezeOutput(1);
        }

        public static async Task HideProgressAsync(this IVsStatusbar statusBar)
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
            object icon = (short)Constants.SBAI_Build;
            statusBar.Animation(0, ref icon);
            statusBar.FreezeOutput(0);
            statusBar.Clear();
        }

        /// <summary>
        /// Forces the Error List to show all categories (errors, warnings, messages)
        /// so O360 findings are visible regardless of the user's current filter.
        /// </summary>
        public static void ForceShowErrors(this ErrorListProvider provider)
        {
            try
            {
                ThreadHelper.ThrowIfNotOnUIThread();
                var dte = (EnvDTE.DTE)Marshal.GetActiveObject("VisualStudio.DTE");
                dte.ExecuteCommand("View.ErrorList");
            }
            catch { /* Error List may already be visible */ }
        }

        private static void Log(ErrorListProvider _errorListProvider, VulnerabilityResponse vulnerability)
        {
            var (lineNo, columnNo) = PopulateLineAndColumnNumber(vulnerability.LineNumber);

            // Resolve the file path: strip any zip prefix, find actual file on disk
            var solutionFolder = GetSolutionFolderPath(currentFilePath);
            var resolvedPath = ResolveFilePath(solutionFolder, vulnerability.FilePath);
            // Store relative path for display (shorter in Error List)
            string displayPath = vulnerability.FilePath;
            if (resolvedPath != null && !string.IsNullOrEmpty(solutionFolder))
            {
                var trimmed = solutionFolder.TrimEnd('\\');
                if (resolvedPath.StartsWith(trimmed, StringComparison.OrdinalIgnoreCase) && resolvedPath.Length > trimmed.Length)
                    displayPath = resolvedPath.Substring(trimmed.Length).TrimStart('\\');
                else
                    displayPath = resolvedPath;
            }

            var errorTask = new ErrorTask
            {
                ErrorCategory = GetErrorCategory(vulnerability.RiskLevel),
                Category = TaskCategory.CodeSense,
                Text = $"[{vulnerability.Title}] {vulnerability.Vulnerability}" ,
                Document = displayPath,
                Line = lineNo - 1,
                Column = columnNo,
                Priority = GetTaskPriority(vulnerability.RiskLevel),
                HelpKeyword = vulnerability.References
            };

            errorTask.Navigate += OnErrorTaskClick;
            errorTask.Help += ErrorTask_Help;
            _errorListProvider.Tasks.Add(errorTask);
        }

        private static (int, int) PopulateLineAndColumnNumber(string lineAndColumn)
        {
            var line = lineAndColumn.Split(',');
            var lineNo = 0;
            var columnNo = 0;
            int.TryParse(line[0], out lineNo);
            int.TryParse(line[1], out columnNo);

            return (lineNo, columnNo);
        }

        private static void ErrorTask_Help(object sender, EventArgs e)
        {
            var errorTask = sender as ErrorTask;
            if (errorTask == null) return;

            // Extract vulnerability type from error text: [Type] Description
            string vulnType = "";
            if (errorTask.Text != null && errorTask.Text.StartsWith("["))
            {
                var endBracket = errorTask.Text.IndexOf(']');
                if (endBracket > 1)
                {
                    vulnType = errorTask.Text.Substring(1, endBracket - 1);
                }
            }

            // Look up offline knowledge base
            var kbEntry = VulnerabilityKnowledgeBase.Lookup(vulnType)
                       ?? VulnerabilityKnowledgeBase.Lookup(errorTask.Text);

            // The finding itself (description and recommendation sent by the server) fills the window when the
            // built-in knowledge base has no entry for this type.
            var row = Offensive360.VSExt.ToolWindow.FindingsStore.RowFor(errorTask.Text, errorTask.Document, errorTask.Line + 1);
            if (kbEntry == null)
            {
                kbEntry = new VulnerabilityKnowledgeBase.VulnKBEntry
                {
                    VulnerabilityId = vulnType,
                    Title = string.IsNullOrWhiteSpace(vulnType) ? "Security Vulnerability" : vulnType,
                    ShortDescription = !string.IsNullOrWhiteSpace(row?.Description) ? row.Description : "No built-in description available for this vulnerability type.",
                    RiskExplanation = "Review the References tab for more information on this finding.",
                    HowToFix = !string.IsNullOrWhiteSpace(row?.Recommendation) ? row.Recommendation : "Please refer to the References tab and the Offensive360 Knowledge Base for remediation guidance.",
                    References = !string.IsNullOrWhiteSpace(row?.References) ? row.References : "https://offensive360.com/academy/",
                    CodePatternBad = "",
                    CodePatternGood = "",
                    CWEs = Array.Empty<string>()
                };
            }

            var dialog = new FixGuidanceDialog(
                kbEntry,
                errorTask.Text,
                errorTask.Document,
                errorTask.Line + 1,
                !string.IsNullOrWhiteSpace(errorTask.HelpKeyword) ? errorTask.HelpKeyword : kbEntry.References,
                row?.Severity);
            dialog.ShowFixTab();
            dialog.ShowDialog();
        }

        private static void OnErrorTaskClick(object sender, EventArgs e)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            try
            {
                var errorTask = sender as ErrorTask;
                if (errorTask == null || string.IsNullOrWhiteSpace(errorTask.Document)) return;

                var solutionFolder = GetSolutionFolderPath(currentFilePath);
                var filePath = ResolveFilePath(solutionFolder, errorTask.Document);

                if (filePath == null)
                {
                    System.Diagnostics.Debug.WriteLine($"Offensive360: File not found — {errorTask.Document} (solution: {solutionFolder})");
                    return;
                }

                // Use ServiceProvider to get DTE from current VS instance
                var dte = (EnvDTE.DTE)Package.GetGlobalService(typeof(EnvDTE.DTE));
                if (dte == null) return;

                dte.MainWindow.Activate();
                dte.ItemOperations.OpenFile(filePath, EnvDTE.Constants.vsViewKindTextView);
                if (dte.ActiveDocument?.Selection is EnvDTE.TextSelection selection)
                {
                    selection.GotoLine(errorTask.Line + 1, true);
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Offensive360: Navigation failed — {ex.Message}");
            }
        }

        /// <summary>
        /// Resolve a file path from the server (relative or absolute) to an absolute path that exists.
        /// Tries multiple strategies so navigation works regardless of how the server returns paths.
        /// </summary>
        private static string ResolveFilePath(string solutionFolder, string document)
        {
            if (string.IsNullOrWhiteSpace(document)) return null;

            // 1. Absolute path as-is
            if (File.Exists(document)) return document;

            // 2. Relative to solution folder
            var normalized = document.Replace('/', '\\');
            if (!string.IsNullOrEmpty(solutionFolder))
            {
                var candidate = Path.Combine(solutionFolder, normalized);
                if (File.Exists(candidate)) return candidate;

                // 3. Strip leading directories one by one (handles zip prefix like "reponame-hash/actual/path")
                var parts = normalized.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 1; i < parts.Length; i++)
                {
                    var stripped = string.Join("\\", parts, i, parts.Length - i);
                    candidate = Path.Combine(solutionFolder, stripped);
                    if (File.Exists(candidate)) return candidate;
                }
            }

            // 4. Search for filename recursively under solution folder (handles nested paths)
            if (!string.IsNullOrEmpty(solutionFolder) && Directory.Exists(solutionFolder))
            {
                var fileName = Path.GetFileName(document);
                try
                {
                    var matches = Directory.GetFiles(solutionFolder, fileName, SearchOption.AllDirectories);
                    if (matches.Length == 1) return matches[0];
                    // If multiple matches, prefer the one whose path contains the document's directory hint
                    var dirHint = Path.GetDirectoryName(document)?.Replace('/', '\\') ?? "";
                    foreach (var m in matches)
                        if (m.IndexOf(dirHint, StringComparison.OrdinalIgnoreCase) >= 0) return m;
                    if (matches.Length > 0) return matches[0];
                }
                catch { }
            }

            return null;
        }

        /// <summary>
        /// Normalizes risk level from either string ("CRITICAL") or numeric ("4") format.
        /// </summary>
        private static string NormalizeRiskLevel(string riskLevel)
        {
            if (string.IsNullOrEmpty(riskLevel)) return "MEDIUM";
            switch (riskLevel.Trim())
            {
                case "0": return "SAFE";
                case "1": return "LOW";
                case "2": return "MEDIUM";
                case "3": return "HIGH";
                case "4": return "CRITICAL";
                default: return riskLevel.ToUpper();
            }
        }

        private static TaskPriority GetTaskPriority(string riskLevel)
        {
            switch (NormalizeRiskLevel(riskLevel))
            {
                case "CRITICAL":
                case "HIGH":
                    return TaskPriority.High;
                case "MEDIUM":
                    return TaskPriority.Normal;
                case "LOW":
                    return TaskPriority.Low;
            }

            return TaskPriority.Normal;
        }

        private static TaskErrorCategory GetErrorCategory(string riskLevel)
        {
            switch (NormalizeRiskLevel(riskLevel))
            {
                case "CRITICAL":
                    return TaskErrorCategory.Error;    // Red icon
                case "HIGH":
                    return TaskErrorCategory.Warning;  // Amber icon
                case "MEDIUM":
                    return TaskErrorCategory.Message;  // Blue icon
                case "LOW":
                    return TaskErrorCategory.Message;  // Blue/info icon (closest to green)
            }

            return TaskErrorCategory.Warning;
        }

        private static async Task<T> PostAsync<T>(string sastEndpoint, HttpContent formData)
        {
            using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
            {
                client.Timeout = TimeSpan.FromHours(4); // Long timeout for 1GB+ customer projects

                var req = new HttpRequestMessage
                {
                    RequestUri = new Uri(sastEndpoint),
                    Method = HttpMethod.Post,
                    Content = formData
                };

                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                var response = await client.SendAsync(req);
                response.EnsureSuccessStatusCode();

                var responseJson = await response.Content.ReadAsStringAsync();
                var scanResponse = JsonConvert.DeserializeObject<T>(responseJson);

                return scanResponse;
            }
        }

        private static async Task<T> GetAsync<T>(string sastEndpoint)
        {
            using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
            {
                var req = new HttpRequestMessage
                {
                    RequestUri = new Uri(sastEndpoint),
                    Method = HttpMethod.Get
                };

                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                var response = await client.SendAsync(req);
                response.EnsureSuccessStatusCode();

                var responseJson = await response.Content.ReadAsStringAsync();
                var scanResponse = JsonConvert.DeserializeObject<T>(responseJson);

                return scanResponse;
            }
        }

        private class AuthResult
        {
            public bool IsAuthorized { get; set; }
            public int? StatusCode { get; set; }
            public bool IsNetworkError { get; set; }
        }

        private static async Task<AuthResult> VerifySastAuthorizationAsync(string sastEndpoint)
        {
            try
            {
                using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
                {
                    client.Timeout = TimeSpan.FromSeconds(15);

                    var req = new HttpRequestMessage
                    {
                        RequestUri = new Uri(sastEndpoint),
                        Method = HttpMethod.Get
                    };

                    req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                    var response = await client.SendAsync(req);
                    var statusCode = (int)response.StatusCode;

                    return new AuthResult
                    {
                        IsAuthorized = response.IsSuccessStatusCode,
                        StatusCode = statusCode,
                        IsNetworkError = false
                    };
                }
            }
            catch (Exception)
            {
                return new AuthResult
                {
                    IsAuthorized = false,
                    StatusCode = null,
                    IsNetworkError = true
                };
            }
        }

        private static string _tempZipPath;

        private static (MultipartFormDataContent, string) GetMultipartFormData(string folderPath = null)
        {
            var projectName = "";

            if (folderPath == null) return (new MultipartFormDataContent(), projectName);

            // Zip to temp file (supports large projects 500MB+)
            _tempZipPath = ZipFolderToFile(folderPath);

            var formData = new MultipartFormDataContent();

            projectName = folderPath.TrimEnd('\\', '/').Split('\\').Last();
            projectName = projectName?.Length > 13 ? projectName.Substring(0, 13) : projectName;
            projectName = $"{projectName}_{Guid.NewGuid()}";

            var fileStream = new FileStream(_tempZipPath, FileMode.Open, FileAccess.Read);
            var streamContent = new StreamContent(fileStream);
            streamContent.Headers.ContentType = MediaTypeHeaderValue.Parse("application/zip");

            formData.Add(streamContent, "\"FileSource\"", $"{projectName}.zip");
            formData.Add(new StringContent(projectName), "\"Name\"");
            formData.Add(new StringContent("VsExtension"), "\"ExternalScanSourceType\"");

            return (formData, projectName);
        }

        /// <summary>
        /// Zips a folder to a temporary file on disk (supports large projects 500MB+).
        /// Returns the path to the temp zip file. Caller must delete after use.
        /// Links (symbolic links, junctions) are not followed and not packed: see ProjectFiles.
        /// </summary>
        private static string ZipFolderToFile(string folderPath)
        {
            if (!Directory.Exists(folderPath)) return null;

            var tempFile = Path.GetTempFileName();
            File.Delete(tempFile);
            tempFile = Path.ChangeExtension(tempFile, ".zip");

            var from = new DirectoryInfo(folderPath);

            using (var zipStream = new FileStream(tempFile, FileMode.Create))
            using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Create))
            {
                foreach (var file in ProjectFiles.Enumerate(folderPath))
                {
                    var ext = Path.GetExtension(file);
                    if (ScanCache.ExcludeExts.Contains(ext)) continue;

                    var fileName = Path.GetFileName(file);
                    if (ScanCache.HasExcludedSuffix(fileName)) continue;

                    var relativePath = file.Substring(from.FullName.Length).TrimStart('\\', '/');
                    var parts = relativePath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Any(p => ScanCache.IsExcludedFolder(p))) continue;

                    try
                    {
                        var fileInfo = new FileInfo(file);
                        if (fileInfo.Length > MaxFileSizeBytes) continue;

                        archive.CreateEntryFromFile(file, relativePath.Replace("\\", "/"));
                    }
                    catch
                    {
                        // Skip files we can't read
                    }
                }
            }

            return tempFile;
        }

        /// <summary>
        /// Zips only the specified files (by relative path) for incremental scanning.
        /// Much faster than full zip for large codebases with few changes.
        /// </summary>
        private static string ZipSpecificFiles(string folderPath, List<string> relativePaths)
        {
            if (!Directory.Exists(folderPath) || relativePaths == null || relativePaths.Count == 0) return null;

            var tempFile = Path.GetTempFileName();
            File.Delete(tempFile);
            tempFile = Path.ChangeExtension(tempFile, ".zip");

            using (var zipStream = new FileStream(tempFile, FileMode.Create))
            using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Create))
            {
                foreach (var relativePath in relativePaths)
                {
                    var fullPath = Path.Combine(folderPath, relativePath);
                    if (!File.Exists(fullPath)) continue;

                    try
                    {
                        var fileInfo = new FileInfo(fullPath);
                        if (fileInfo.Length > MaxFileSizeBytes) continue;

                        archive.CreateEntryFromFile(fullPath, relativePath.Replace("\\", "/"));
                    }
                    catch
                    {
                        // Skip files we can't read
                    }
                }
            }

            return tempFile;
        }

        /// <summary>
        /// Splits the solution into multiple zip files, each ≤ <paramref name="bucketSourceBytes"/>
        /// of raw source. Used when the single full zip would exceed the gateway timeout
        /// budget. Each chunk is scanned independently and findings are merged client-side.
        ///
        /// Bucketing rule: walk the file tree depth-first, accumulate files (with the same
        /// exclusion rules as ZipFolderToFile) into a running bucket; when adding the next
        /// file would push the bucket over the limit, seal it and start a new one. This
        /// preserves directory locality (most files in the same folder land in the same chunk)
        /// without relying on top-level structure that some projects don't have.
        /// </summary>
        private static List<string> ZipFolderToChunks(string folderPath, long bucketSourceBytes)
        {
            var zips = new List<string>();
            if (!Directory.Exists(folderPath)) return zips;

            var from = new DirectoryInfo(folderPath);
            var bucket = new List<(string abs, string rel, long size)>();
            long bucketBytes = 0;

            void FlushBucket()
            {
                if (bucket.Count == 0) return;
                var tempFile = Path.GetTempFileName();
                try { File.Delete(tempFile); } catch { }
                tempFile = Path.ChangeExtension(tempFile, ".zip");
                using (var zipStream = new FileStream(tempFile, FileMode.Create))
                using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Create))
                {
                    foreach (var (abs, rel, _) in bucket)
                    {
                        try { archive.CreateEntryFromFile(abs, rel.Replace("\\", "/")); }
                        catch { /* skip unreadable files */ }
                    }
                }
                zips.Add(tempFile);
                bucket.Clear();
                bucketBytes = 0;
            }

            // Same file list as ZipFolderToFile: links are not followed and not packed.
            foreach (var file in ProjectFiles.Enumerate(folderPath))
            {
                var ext = Path.GetExtension(file);
                if (ScanCache.ExcludeExts.Contains(ext)) continue;

                var fileName = Path.GetFileName(file);
                if (ScanCache.HasExcludedSuffix(fileName)) continue;

                var relativePath = file.Substring(from.FullName.Length).TrimStart('\\', '/');
                var parts = relativePath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Any(p => ScanCache.IsExcludedFolder(p))) continue;

                long len;
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.Length > MaxFileSizeBytes) continue;
                    len = fi.Length;
                }
                catch { continue; }

                if (bucketBytes > 0 && bucketBytes + len > bucketSourceBytes) FlushBucket();
                bucket.Add((file, relativePath, len));
                bucketBytes += len;
            }
            FlushBucket();
            return zips;
        }

        // Legacy in-memory version kept for backward compat
        private static byte[] ZipFolders(string folderPath)
        {
            var tempFile = ZipFolderToFile(folderPath);
            if (tempFile == null) return null;
            try { return File.ReadAllBytes(tempFile); }
            finally { try { File.Delete(tempFile); } catch { } }
        }

        public static string GetSolutionFolderPath(string solutionFilePath)
        {
            if (string.IsNullOrEmpty(solutionFilePath)) return "";

            // If it's a directory (Folder View mode), return it directly
            if (Directory.Exists(solutionFilePath))
                return solutionFilePath.TrimEnd('\\', '/') + "\\";

            // If it's a file (.sln), return its parent directory
            if (File.Exists(solutionFilePath))
                return Path.GetDirectoryName(solutionFilePath) + "\\";

            // Fallback: strip the last path component
            return solutionFilePath.Replace(solutionFilePath.Split('\\').Last(), "");
        }

        private static async Task ValidateSettingsAsync()
        {
            if (string.IsNullOrWhiteSpace(Settings.Default.BaseUrl) || Settings.Default.BaseUrl == "<Replace with SAST API base url>")
            {
                throw new ArgumentException("Please setup base url under Offensive 360 settings");
            }
            else if (string.IsNullOrWhiteSpace(Settings.Default.AccessToken) || Settings.Default.AccessToken == "<Replace with SAST API access token starting with ey..>")
            {
                throw new ArgumentException("Please setup access token under Offensive 360 settings");
            }
            else
            {
                Uri uriResult;
                bool isValidEndpoint = Uri.TryCreate(Settings.Default.BaseUrl, UriKind.Absolute, out uriResult);
                isValidEndpoint = uriResult?.Scheme == Uri.UriSchemeHttp || uriResult?.Scheme == Uri.UriSchemeHttps;

                if (!isValidEndpoint)
                {
                    throw new ArgumentException("Please setup correct base url under Offensive 360 settings");
                }

                // Skip validation — go straight to scan. The upload itself will fail fast if server is unreachable.
                // Previous curl-based validation was intermittently deadlocking in the VS process context.
                System.Diagnostics.Debug.WriteLine("Offensive360: Skipping pre-validation, will validate during upload");
            }
        }

        /// <summary>
        /// Validates server connectivity using curl to avoid .NET HttpClient SSL issues
        /// with self-signed certificates and nginx SSL renegotiation on on-prem instances.
        /// </summary>
        private static async Task<AuthResult> VerifyServerViaCurlAsync(string baseUrl, string token)
        {
            try
            {
                var bashPath = @"C:\Program Files\Git\bin\bash.exe";
                if (!File.Exists(bashPath))
                    bashPath = @"C:\Program Files (x86)\Git\bin\bash.exe";
                if (!File.Exists(bashPath))
                {
                    // Fall back to .NET HttpClient if no bash
                    return await VerifySastAuthorizationAsync($"{baseUrl}{projectEndpoint}?page=1&pageSize=1");
                }

                // Use curl.exe directly (not via bash) — simpler and avoids shell quoting issues
                var curlPath = @"C:\Program Files\Git\mingw64\bin\curl.exe";
                if (!File.Exists(curlPath))
                    curlPath = @"C:\Program Files (x86)\Git\mingw64\bin\curl.exe";
                if (!File.Exists(curlPath))
                {
                    // Fall back to .NET HttpClient if no curl
                    return await VerifySastAuthorizationAsync($"{baseUrl}{projectEndpoint}?page=1&pageSize=1");
                }

                var psi = new ProcessStartInfo
                {
                    FileName = curlPath,
                    Arguments = $"-sk --connect-timeout 10 --max-time 15 -o NUL -w \"%{{http_code}}\" -H \"Authorization: Bearer {token}\" \"{baseUrl}/app/api/HealthCheck\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = false  // Don't redirect stderr — prevents deadlock
                };

                try
                {
                    string curlOutput = "";
                    using (var process = Process.Start(psi))
                    {
                        // Read stdout asynchronously to avoid deadlocks
                        var stdoutBuilder = new System.Text.StringBuilder();
                        process.OutputDataReceived += (s, args) => { if (args.Data != null) stdoutBuilder.Append(args.Data); };
                        process.BeginOutputReadLine();
                        var exited = await Task.Run(() => process.WaitForExit(20000));
                        curlOutput = stdoutBuilder.ToString();
                        if (!exited)
                        {
                            try { process.Kill(); } catch { }
                            return new AuthResult { IsAuthorized = false, StatusCode = null, IsNetworkError = true };
                        }
                    }

                    System.Diagnostics.Debug.WriteLine($"Offensive360: curl health check output: '{curlOutput.Trim()}'");
                    string codeStr = curlOutput.Trim();
                    int.TryParse(codeStr, out int httpCode);

                    if (httpCode == 0)
                        return new AuthResult { IsAuthorized = false, StatusCode = null, IsNetworkError = true };

                    // HealthCheck returns 401 when running (no auth needed to confirm server is alive)
                    // 401 = server is running and reachable, just not authorized for this endpoint
                    // 200 = server is running
                    // 403 = server is running, token has limited access
                    return new AuthResult
                    {
                        IsAuthorized = httpCode == 200 || httpCode == 401 || httpCode == 403,
                        StatusCode = httpCode,
                        IsNetworkError = false
                    };
                }
                finally
                {
                    // No temp files to clean up — using direct curl output
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Offensive360: VerifyServerViaCurlAsync failed — {ex.GetType().Name}: {ex.Message}");
                return new AuthResult { IsAuthorized = false, StatusCode = null, IsNetworkError = true };
            }
        }

        private class SastHttpException : Exception
        {
            public HttpStatusCode StatusCode { get; }
            public SastHttpException(HttpStatusCode code, string message) : base(message) { StatusCode = code; }
        }

        private static async Task<string> PostAsStringAsync(string sastEndpoint, HttpContent formData)
        {
            using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
            {
                client.Timeout = TimeSpan.FromHours(4); // Long timeout for 1GB+ customer projects

                var req = new HttpRequestMessage
                {
                    RequestUri = new Uri(sastEndpoint),
                    Method = HttpMethod.Post,
                    Content = formData
                };

                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                var response = await client.SendAsync(req);
                if (!response.IsSuccessStatusCode)
                {
                    throw new SastHttpException(response.StatusCode, $"Server returned {(int)response.StatusCode}");
                }

                return await response.Content.ReadAsStringAsync();
            }
        }

        /// <summary>
        /// Posts a multipart scan upload with multiple fallback strategies:
        /// 1. Git curl (preferred, handles most SSL edge cases)
        /// 2. .NET HttpClient with forced TLS 1.2 + cert bypass (works when curl/SChannel hits nginx renegotiation)
        /// 3. Python requests with OpenSSL (last resort, only if Python is installed)
        /// </summary>
        private static async Task<(int httpCode, string body)> PostScanViaCurl(string endpoint, string token, string zipFilePath, string projectName)
        {
            // Attempt 1: Git curl
            var curlResult = await PostScanViaCurlInternal(endpoint, token, zipFilePath, projectName);
            if (curlResult.httpCode != 0 && curlResult.httpCode != 502)
                return curlResult;

            try { Offensive360.VSExt.Helpers.O360Logger.Log($"curl returned HTTP {curlResult.httpCode}, trying .NET HttpClient fallback..."); } catch {}

            // Attempt 2: .NET HttpClient with forced TLS 1.2 and cert bypass.
            // This is the most reliable path when Git curl/SChannel can't negotiate
            // with the customer's nginx — HttpClient uses a different TLS stack.
            var dotnetResult = await PostScanViaDotNetAsync(endpoint, token, zipFilePath, projectName);
            if (dotnetResult.httpCode != 0 && dotnetResult.httpCode != 502)
                return dotnetResult;

            try { Offensive360.VSExt.Helpers.O360Logger.Log($".NET HttpClient returned HTTP {dotnetResult.httpCode}, trying Python fallback..."); } catch {}

            // Attempt 3: Python requests with OpenSSL (last resort)
            var pythonResult = await PostScanViaPython(endpoint, token, zipFilePath, projectName);
            if (pythonResult.httpCode != 0)
                return pythonResult;

            // All failed — return whichever got closest to a real response
            if (curlResult.httpCode != 0) return curlResult;
            if (dotnetResult.httpCode != 0) return dotnetResult;
            return pythonResult;
        }

        /// <summary>
        /// .NET HttpClient upload path. Forces TLS 1.2 and accepts any certificate.
        /// Works on customer machines where Git curl's SChannel hits SSL renegotiation issues
        /// with on-prem nginx, and where Python is not installed.
        /// </summary>
        private static async Task<(int httpCode, string body)> PostScanViaDotNetAsync(string endpoint, string token, string zipFilePath, string projectName)
        {
            try
            {
                // Force TLS 1.2 (older .NET Framework defaults to TLS 1.0/1.1 which nginx rejects)
                try { System.Net.ServicePointManager.SecurityProtocol |= System.Net.SecurityProtocolType.Tls12; } catch { }

                var handler = new HttpClientHandler
                {
                    ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true,
                    AllowAutoRedirect = true
                };

                using (var client = new HttpClient(handler, disposeHandler: true))
                {
                    client.Timeout = TimeSpan.FromHours(4);
                    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

                    using (var form = new MultipartFormDataContent())
                    using (var fileStream = new FileStream(zipFilePath, FileMode.Open, FileAccess.Read))
                    {
                        var fileContent = new StreamContent(fileStream);
                        fileContent.Headers.ContentType = MediaTypeHeaderValue.Parse("application/zip");
                        form.Add(fileContent, "FileSource", $"{projectName}.zip");
                        form.Add(new StringContent(projectName), "Name");
                        form.Add(new StringContent("VsExtension"), "ExternalScanSourceType");
                        // Temporary scan — server auto-deletes the project after the scan.
                        // Plugin-triggered scans MUST NOT persist on the dashboard.
                        if (endpoint.IndexOf("/ExternalScan", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            form.Add(new StringContent("True"), "KeepInvisibleAndDeletePostScan");
                        }

                        try { Offensive360.VSExt.Helpers.O360Logger.Log($".NET HttpClient POST {endpoint}..."); } catch {}
                        var resp = await client.PostAsync(endpoint, form).ConfigureAwait(false);
                        var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                        try { Offensive360.VSExt.Helpers.O360Logger.Log($".NET HttpClient HTTP {(int)resp.StatusCode}, body length={body?.Length ?? 0}"); } catch {}
                        return ((int)resp.StatusCode, body ?? "");
                    }
                }
            }
            catch (Exception ex)
            {
                // Flatten exception chain for logging
                var root = ex; while (root.InnerException != null) root = root.InnerException;
                try { Offensive360.VSExt.Helpers.O360Logger.Log($".NET HttpClient EXCEPTION: {ex.GetType().Name}: {ex.Message} | Inner: {root.GetType().Name}: {root.Message}"); } catch {}
                return (0, $".NET HttpClient error: {root.GetType().Name}: {root.Message}");
            }
        }

        /// <summary>
        /// Uploads via Python requests (uses OpenSSL, not Schannel).
        /// Handles servers where curl/Schannel fails on SSL renegotiation during multipart POST.
        /// </summary>
        private static async Task<(int httpCode, string body)> PostScanViaPython(string endpoint, string token, string zipFilePath, string projectName)
        {
            var pythonPath = @"C:\Program Files\Python312\python.exe";
            if (!File.Exists(pythonPath))
            {
                // Try common Python paths
                foreach (var p in new[] { @"C:\Python312\python.exe", @"C:\Python311\python.exe", @"C:\Python310\python.exe" })
                    if (File.Exists(p)) { pythonPath = p; break; }
            }
            if (!File.Exists(pythonPath))
            {
                // Try PATH
                pythonPath = "python";
            }

            var outputFile = Path.GetTempFileName();
            var statusFile = Path.GetTempFileName();
            var scriptFile = Path.GetTempFileName() + ".py";

            // KeepInvisibleAndDeletePostScan=True on ExternalScan → server auto-deletes
            // the project after the scan. Plugin-triggered scans do not persist on the dashboard.
            var isExternalScan = endpoint.IndexOf("/ExternalScan", StringComparison.OrdinalIgnoreCase) >= 0;
            var scriptContent = $@"
import sys, json
try:
    import requests, urllib3
    urllib3.disable_warnings()
    resp = requests.post(
        '{endpoint}',
        headers={{'Authorization': 'Bearer {token}'}},
        files={{'FileSource': ('{projectName}.zip', open(r'{zipFilePath}', 'rb'), 'application/zip')}},
        data={{'Name': '{projectName}', 'ExternalScanSourceType': 'VsExtension'{(isExternalScan ? ", 'KeepInvisibleAndDeletePostScan': 'True'" : "")}}},
        verify=False, timeout=900
    )
    with open(r'{outputFile}', 'w') as f: f.write(resp.text)
    with open(r'{statusFile}', 'w') as f: f.write(str(resp.status_code))
except Exception as e:
    with open(r'{statusFile}', 'w') as f: f.write('0')
    with open(r'{outputFile}', 'w') as f: f.write(str(e))
";
            File.WriteAllText(scriptFile, scriptContent);

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = pythonPath,
                    Arguments = $"\"{scriptFile}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var process = Process.Start(psi))
                {
                    var exited = await Task.Run(() => process.WaitForExit(960000));
                    if (!exited)
                    {
                        try { process.Kill(); } catch { }
                        return (0, "Python upload timed out");
                    }
                }

                string body = File.Exists(outputFile) ? File.ReadAllText(outputFile) : "";
                string codeStr = File.Exists(statusFile) ? File.ReadAllText(statusFile).Trim() : "0";
                int.TryParse(codeStr, out int httpCode);
                return (httpCode, body);
            }
            catch
            {
                return (0, "Python not available");
            }
            finally
            {
                try { File.Delete(outputFile); } catch { }
                try { File.Delete(statusFile); } catch { }
                try { File.Delete(scriptFile); } catch { }
            }
        }

        private static async Task<(int httpCode, string body)> PostScanViaCurlInternal(string endpoint, string token, string zipFilePath, string projectName)
        {
            // Use Git's curl directly (better SSL compatibility than system curl)
            var curlPath = @"C:\Program Files\Git\mingw64\bin\curl.exe";
            if (!File.Exists(curlPath))
                curlPath = @"C:\Program Files (x86)\Git\mingw64\bin\curl.exe";
            if (!File.Exists(curlPath))
                curlPath = "curl";

            // Capture stderr to a file so we can diagnose SSL / connection failures.
            // Using -v + --stderr file is deadlock-safe because curl writes directly
            // to the file; we don't read stderr from the pipe.
            var stderrFile = Path.GetTempFileName();

            // ExternalScan path requires the temporary-project flag so the server
            // auto-deletes the project after the scan (no dashboard traces).
            var isExternalScan = endpoint.IndexOf("/ExternalScan", StringComparison.OrdinalIgnoreCase) >= 0;
            var keepFlag = isExternalScan ? "-F \"KeepInvisibleAndDeletePostScan=True\" " : "";

            var psi = new ProcessStartInfo
            {
                FileName = curlPath,
                // Long timeouts for very large customer projects (~1GB source).
                // connect-timeout 60s, max-time 14400s (4 hours).
                // --stderr writes verbose output to file (deadlock-safe).
                Arguments = $"-skv --connect-timeout 60 --max-time 14400 " +
                    $"--stderr \"{stderrFile}\" " +
                    $"-w \"|||HTTP_CODE:%{{http_code}}\" " +
                    $"-F \"FileSource=@{zipFilePath};type=application/zip\" " +
                    $"-F \"Name={projectName}\" " +
                    $"-F \"ExternalScanSourceType=VsExtension\" " +
                    keepFlag +
                    $"-H \"Authorization: Bearer {token}\" " +
                    $"\"{endpoint}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = false
            };

            System.Diagnostics.Debug.WriteLine($"Offensive360: curl upload → {endpoint}");

            try
            {
                using (var process = Process.Start(psi))
                {
                    var stdoutBuilder = new System.Text.StringBuilder();
                    process.OutputDataReceived += (s, args) => { if (args.Data != null) stdoutBuilder.Append(args.Data); };
                    process.BeginOutputReadLine();

                    // Watchdog: 4h 5min — slightly longer than curl's --max-time 14400
                    var exited = await Task.Run(() => process.WaitForExit(14700000));
                    if (!exited)
                    {
                        try { process.Kill(); } catch { }
                        throw new TimeoutException("Scan upload timed out after 4 hours. Please contact your O360 administrator if your project is exceptionally large.");
                    }

                    var output = stdoutBuilder.ToString();

                    // Parse response — HTTP code is after |||HTTP_CODE: marker
                    var marker = "|||HTTP_CODE:";
                    var markerIdx = output.LastIndexOf(marker);
                    int httpCode = 0;
                    string body = output;
                    if (markerIdx >= 0)
                    {
                        int.TryParse(output.Substring(markerIdx + marker.Length).Trim(), out httpCode);
                        body = output.Substring(0, markerIdx);
                    }

                    System.Diagnostics.Debug.WriteLine($"Offensive360: curl result — HTTP {httpCode}, body length {body.Length}, exit {process.ExitCode}");

                    // Log diagnostic info on failure so we can see *why* curl failed
                    if (httpCode == 0 || process.ExitCode != 0)
                    {
                        try
                        {
                            var stderrContent = File.Exists(stderrFile) ? File.ReadAllText(stderrFile) : "";
                            // Keep the last ~800 chars so the log isn't flooded
                            if (stderrContent.Length > 800)
                                stderrContent = "..." + stderrContent.Substring(stderrContent.Length - 800);
                            Offensive360.VSExt.Helpers.O360Logger.Log($"curl exit={process.ExitCode} httpCode={httpCode}\ncurl stderr tail:\n{stderrContent}");
                        }
                        catch { }
                    }

                    return (httpCode, body);
                }
            }
            finally
            {
                try { if (File.Exists(stderrFile)) File.Delete(stderrFile); } catch { }
            }
        }

        /// <summary>
        /// Polls until scan completes, then immediately fetches results before
        /// the server deletes the ephemeral project (KeepInvisibleAndDeletePostScan).
        /// </summary>
        private static async Task<ScanResponse> WaitForScanAndFetchResultsAsync(IVsStatusbar statusBar, string projectId, string scanMessagePrefix)
        {
            var pollPeriod = TimeSpan.FromSeconds(10);
            // 4-hour result polling cap for 1GB+ projects with long server-side analysis
            var maxWaitTime = TimeSpan.FromHours(4);
            var stopWatch = new Stopwatch();
            stopWatch.Start();
            var firstPoll = true;

            do
            {
                // Short initial delay (3s), then standard interval — avoids missing fast scans
                await Task.Delay(firstPoll ? TimeSpan.FromSeconds(3) : pollPeriod);
                firstPoll = false;

                var statusUrl = $"{Settings.Default.BaseUrl.TrimEnd('/')}{projectEndpoint}/{projectId}";

                using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
                {
                    var req = new HttpRequestMessage
                    {
                        RequestUri = new Uri(statusUrl),
                        Method = HttpMethod.Get
                    };
                    req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                    var response = await client.SendAsync(req);

                    if (response.StatusCode == HttpStatusCode.NotFound)
                    {
                        stopWatch.Stop();
                        throw new Exception("Project not found (404). The scan may have been deleted by the server.");
                    }

                    if (response.IsSuccessStatusCode)
                    {
                        var body = await response.Content.ReadAsStringAsync();
                        var project = Newtonsoft.Json.Linq.JObject.Parse(body);
                        var status = project.Value<int>("status");

                        switch (status)
                        {
                            case 2: // Succeeded
                            case 4: // Partial Failed
                                stopWatch.Stop();
                                await statusBar.ShowProgressAsync($"{scanMessagePrefix} — retrieving results");
                                // Fetch results IMMEDIATELY before server deletes the ephemeral project
                                return await GetScanResultsAsync(projectId);
                            case 3: // Failed
                                throw new Exception("Scan failed on server");
                            case 5: // Skipped
                                throw new Exception("Scan was skipped by server");
                            default: // 0=Queued, 1=InProgress
                                var statusText = status == 0 ? "queued" : status == 1 ? "in progress" : $"status {status}";
                                await statusBar.ShowProgressAsync($"{scanMessagePrefix} is {statusText}");
                                break;
                        }
                    }
                }
            }
            while (stopWatch.Elapsed < maxWaitTime);

            stopWatch.Stop();
            throw new TimeoutException($"Scan timed out after {maxWaitTime.TotalMinutes} minutes");
        }

        /// <summary>
        /// Deletes a project from the server to avoid leaving scan artifacts visible in the dashboard.
        /// </summary>
        private static async Task DeleteProjectAsync(string projectId)
        {
            try
            {
                var url = $"{Settings.Default.BaseUrl.TrimEnd('/')}{projectEndpoint}/{projectId}";
                using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
                {
                    var req = new HttpRequestMessage
                    {
                        RequestUri = new Uri(url),
                        Method = HttpMethod.Delete
                    };
                    req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);
                    await client.SendAsync(req);
                }
            }
            catch { /* best-effort cleanup */ }
        }

        private static readonly string[] riskLevelNames = { "SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL" };

        /// <summary>
        /// Reads a single 1-based line from a file. Returns null on any failure
        /// (file missing, line out of range, IO error) so callers can fall back.
        /// </summary>
        private static string ReadFileLineSafe(string absoluteFilePath, int oneBasedLine)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(absoluteFilePath) || oneBasedLine <= 0) return null;
                if (!File.Exists(absoluteFilePath)) return null;
                using (var reader = new StreamReader(absoluteFilePath))
                {
                    string line = null;
                    for (int i = 0; i < oneBasedLine; i++)
                    {
                        line = reader.ReadLine();
                        if (line == null) return null;
                    }
                    return line?.Trim();
                }
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Decodes a base64-encoded code snippet if the server returned one.
        /// The AI engine sometimes returns code snippets base64-encoded; heuristic-detect
        /// and decode. Returns the input unchanged if it's clearly plain text.
        /// </summary>
        private static string TryDecodeBase64CodeSnippet(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return "";
            // Plain code almost always contains a space, paren, quote, or semicolon
            if (value.IndexOf(' ') >= 0 || value.IndexOf('(') >= 0 || value.IndexOf('"') >= 0 || (value.IndexOf('=') >= 0 && value.IndexOf(';') >= 0))
                return value;
            try
            {
                var bytes = Convert.FromBase64String(value.Trim());
                var decoded = System.Text.Encoding.UTF8.GetString(bytes);
                // Verify decoded looks like printable text
                foreach (var c in decoded)
                {
                    if (c < 9 || (c > 13 && c < 32) || c > 126) return value; // keep original
                }
                return decoded;
            }
            catch
            {
                return value;
            }
        }

        /// <summary>
        /// Best-effort resolution of an absolute file path for the tool window's double-click
        /// navigation. Tries filePath (raw), filePath joined to the solution folder, and a
        /// recursive search by file name under the solution folder (strips any zip prefix).
        /// Returns null if nothing matches — the tool window handles null gracefully.
        /// </summary>
        private static string ResolveAbsoluteFilePath(string solutionFolder, string filePath, string fileName)
        {
            try
            {
                // Server may return a path that's already an absolute Windows path (e.g.
                // "C:\...\file.cs") — keep it. If it's relative ("Controllers/file.cs")
                // we MUST anchor it to the solution folder; otherwise File.Exists will
                // succeed against VS's cwd and we'll hand a relative string to
                // dte.ItemOperations.OpenFile, which silently fails (returns null) and
                // the tool window's navigation appears to do nothing.
                if (!string.IsNullOrWhiteSpace(filePath) && Path.IsPathRooted(filePath) && File.Exists(filePath))
                    return filePath;

                if (!string.IsNullOrWhiteSpace(solutionFolder) && !string.IsNullOrWhiteSpace(filePath))
                {
                    var joined = Path.Combine(solutionFolder, filePath.TrimStart('\\', '/'));
                    if (File.Exists(joined)) return Path.GetFullPath(joined);
                    var parts = filePath.Replace('\\', '/').Split('/');
                    for (int start = 1; start < parts.Length; start++)
                    {
                        var sub = string.Join("\\", parts, start, parts.Length - start);
                        var candidate = Path.Combine(solutionFolder, sub);
                        if (File.Exists(candidate)) return Path.GetFullPath(candidate);
                    }
                }
                if (!string.IsNullOrWhiteSpace(solutionFolder) && !string.IsNullOrWhiteSpace(fileName))
                {
                    var matches = Directory.GetFiles(solutionFolder, fileName, SearchOption.AllDirectories);
                    if (matches != null && matches.Length > 0) return Path.GetFullPath(matches[0]);
                }
            }
            catch { }
            return null;
        }

        private static async Task<ScanResponse> GetScanResultsAsync(string projectId)
        {
            // Wait for server to populate results — poll project for vulnerabilitiesCount > 0
            for (int attempt = 0; attempt < 12; attempt++)
            {
                try
                {
                    var checkUrl = $"{Settings.Default.BaseUrl.TrimEnd('/')}{projectEndpoint}/{projectId}";
                    using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
                    {
                        var req = new HttpRequestMessage { RequestUri = new Uri(checkUrl), Method = HttpMethod.Get };
                        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);
                        var resp = await client.SendAsync(req);
                        if (resp.IsSuccessStatusCode)
                        {
                            var body = await resp.Content.ReadAsStringAsync();
                            var project = Newtonsoft.Json.Linq.JObject.Parse(body);
                            var vulnCount = project.Value<int>("vulnerabilitiesCount");
                            if (vulnCount > 0) break;
                        }
                    }
                }
                catch { break; }
                await Task.Delay(5000);
            }

            // Fetch results
            var results = await FetchLangResultsAsync(projectId);
            if (results.Vulnerabilities != null && results.Vulnerabilities.Any())
                return results;

            // One more try after 10s
            await Task.Delay(10000);
            return await FetchLangResultsAsync(projectId);
        }

        /// <summary>
        /// Looks up an existing dashboard project whose name matches the given solution name.
        /// Uses /app/api/Project (accessible to External tokens as of 2026-04-08 server update).
        /// Matching: exact (case-insensitive), then normalized (strip dots/spaces/underscores/hyphens).
        /// Returns null if no match, or throws on server-side errors (401/403/LICENSE_REQUIRED).
        /// </summary>
        private static async Task<string> FindMatchingDashboardProjectAsync(string solutionBaseName)
        {
            if (string.IsNullOrWhiteSpace(solutionBaseName)) return null;

            var url = $"{Settings.Default.BaseUrl.TrimEnd('/')}/app/api/Project";
            using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
            {
                client.Timeout = TimeSpan.FromSeconds(15);
                var req = new HttpRequestMessage { RequestUri = new Uri(url), Method = HttpMethod.Get };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                var resp = await client.SendAsync(req);
                var body = await resp.Content.ReadAsStringAsync();

                if (resp.StatusCode == HttpStatusCode.Forbidden || resp.StatusCode == HttpStatusCode.Unauthorized)
                {
                    // Propagate so caller can distinguish license-lock vs permission issue
                    if (!string.IsNullOrEmpty(body) && body.IndexOf("LICENSE_REQUIRED", StringComparison.OrdinalIgnoreCase) >= 0)
                        throw new HttpRequestException("LICENSE_REQUIRED: " + body);
                    // Not licensed to read projects — caller will fall back to temp scan
                    return null;
                }
                if (!resp.IsSuccessStatusCode) return null;

                var jo = Newtonsoft.Json.Linq.JToken.Parse(body);
                var items = jo is Newtonsoft.Json.Linq.JArray arr ? arr : (jo["pageItems"] as Newtonsoft.Json.Linq.JArray) ?? new Newtonsoft.Json.Linq.JArray();

                string Norm(string s) => (s ?? "").ToLowerInvariant()
                    .Replace(".", "").Replace(" ", "").Replace("_", "").Replace("-", "").Replace("/", "").Replace("\\", "");
                var target = Norm(solutionBaseName);

                // Pass 1: exact (case-insensitive)
                foreach (var it in items)
                {
                    var name = it.Value<string>("name") ?? "";
                    if (string.Equals(name, solutionBaseName, StringComparison.OrdinalIgnoreCase))
                        return it.Value<string>("id");
                }
                // Pass 2: normalized match (strip dots/spaces/underscores/hyphens)
                foreach (var it in items)
                {
                    var name = it.Value<string>("name") ?? "";
                    if (Norm(name) == target)
                        return it.Value<string>("id");
                }
                // Pass 3: contains match (last resort — e.g. solution "WebGoat.NET" matches "WebGoatNET-master")
                foreach (var it in items)
                {
                    var name = it.Value<string>("name") ?? "";
                    if (!string.IsNullOrEmpty(name) && Norm(name).IndexOf(target, StringComparison.Ordinal) >= 0)
                        return it.Value<string>("id");
                }
                return null;
            }
        }

        private static async Task<ScanResponse> FetchLangResultsAsync(string projectId)
        {
            var resultsUrl = $"{Settings.Default.BaseUrl.TrimEnd('/')}{projectEndpoint}/{projectId}/LangaugeScanResult";

            using (var client = new HttpClient(CreateHandler(), disposeHandler: true))
            {
                client.Timeout = TimeSpan.FromMinutes(2);
                var req = new HttpRequestMessage
                {
                    RequestUri = new Uri(resultsUrl),
                    Method = HttpMethod.Get
                };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Settings.Default.AccessToken);

                var response = await client.SendAsync(req);
                if (response.StatusCode == HttpStatusCode.Forbidden)
                {
                    var bodyForbidden = await response.Content.ReadAsStringAsync();
                    if (!string.IsNullOrEmpty(bodyForbidden) && bodyForbidden.IndexOf("LICENSE_REQUIRED", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        throw new HttpRequestException("LICENSE_REQUIRED: " + bodyForbidden);
                    }
                    throw new HttpRequestException("Forbidden (External token may not have read access yet)");
                }
                response.EnsureSuccessStatusCode();

                var body = await response.Content.ReadAsStringAsync();
                var items = Newtonsoft.Json.Linq.JToken.Parse(body);

                // The response may be an array directly or an object with pageItems
                var array = items is Newtonsoft.Json.Linq.JArray
                    ? (Newtonsoft.Json.Linq.JArray)items
                    : items["pageItems"] as Newtonsoft.Json.Linq.JArray ?? new Newtonsoft.Json.Linq.JArray();

                var vulnerabilities = array.Select(item => new VulnerabilityResponse
                {
                    // Map ALL fields the dashboard returns. Title prefers "title" then "type".
                    Title = item.Value<string>("title") ?? item.Value<string>("type") ?? "",
                    LineNumber = $"{item.Value<int>("lineNo")},{item.Value<int>("columnNo")}",
                    RiskLevel = MapRiskLevel(item.Value<int>("riskLevel")),
                    Vulnerability = item.Value<string>("vulnerability") ?? "",
                    FileName = item.Value<string>("fileName") ?? "",
                    FilePath = item.Value<string>("filePath") ?? "",
                    References = item.Value<string>("references") ?? "",
                    Recommendation = item.Value<string>("recommendation") ?? "",
                    CodeSnippet = item.Value<string>("codeSnippet") ?? "",
                    Effect = item.Value<string>("effect") ?? ""
                }).ToList();

                return new ScanResponse
                {
                    Vulnerabilities = vulnerabilities,
                    TotalVulnerabilities = vulnerabilities.Count,
                    ProjectId = projectId
                };
            }
        }

        private static string MapRiskLevel(int level)
        {
            if (level >= 0 && level < riskLevelNames.Length)
                return riskLevelNames[level];
            return "MEDIUM";
        }
    }
}
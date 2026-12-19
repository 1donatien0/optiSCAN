// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

[CollectionDefinition(nameof(FreshclamUpdaterTests), DisableParallelization = true)]
public sealed class FreshclamUpdaterTestsCollection;

/// <summary>
/// Sur un jeton élevé, FreshclamUpdater lit le dossier de signatures partagé,
/// pas le répertoire temporaire du test. Un dossier privé peut être vidé puis
/// restauré. Un dossier partagé n'est pas vidé : on n'y change que les dates.
/// </summary>
internal sealed class FreshclamDatabaseIsolation : IDisposable
{
    private static readonly string[] DatabaseFiles = ["daily.cld", "daily.cvd", "main.cld", "main.cvd"];

    private readonly string _databaseDir;
    private readonly string? _backupDir;
    private readonly bool _existed;
    private readonly bool _exclusive;
    private readonly Dictionary<string, DateTime> _originalWriteTimes = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _createdFiles = new(StringComparer.OrdinalIgnoreCase);

    public FreshclamDatabaseIsolation(string clamavDir)
    {
        _databaseDir = ClamAvDatabasePaths.ResolveWritableDatabaseDir(clamavDir);
        _existed = Directory.Exists(_databaseDir);
        Directory.CreateDirectory(_databaseDir);
        _exclusive = IsUnderRoot(_databaseDir, clamavDir);

        if (_exclusive)
        {
            _backupDir = Path.Combine(Path.GetTempPath(), "optiscan_fc_bak_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_backupDir);
            foreach (var name in DatabaseFiles)
            {
                var path = Path.Combine(_databaseDir, name);
                if (!File.Exists(path))
                    continue;
                var backup = Path.Combine(_backupDir, name);
                File.Copy(path, backup, overwrite: true);
                File.SetLastWriteTimeUtc(backup, File.GetLastWriteTimeUtc(path));
                File.Delete(path);
            }

            return;
        }

        foreach (var name in DatabaseFiles)
        {
            var path = Path.Combine(_databaseDir, name);
            if (File.Exists(path))
                _originalWriteTimes[path] = File.GetLastWriteTimeUtc(path);
        }
    }

    public string DatabaseDir => _databaseDir;

    public bool OwnsExclusiveDatabase => _exclusive;

    public void PrepareTimestampedStub(DateTime stampUtc)
    {
        if (_exclusive)
        {
            var cvd = Path.Combine(_databaseDir, "daily.cvd");
            File.WriteAllText(cvd, "stub");
            File.SetLastWriteTimeUtc(cvd, stampUtc);
            return;
        }

        var stampedAny = false;
        foreach (var name in DatabaseFiles)
        {
            var path = Path.Combine(_databaseDir, name);
            if (!File.Exists(path))
                continue;
            File.SetLastWriteTimeUtc(path, stampUtc);
            stampedAny = true;
        }

        if (stampedAny)
            return;

        var created = Path.Combine(_databaseDir, "daily.cvd");
        File.WriteAllText(created, "stub");
        File.SetLastWriteTimeUtc(created, stampUtc);
        _createdFiles.Add(created);
    }

    public void Dispose()
    {
        if (_exclusive)
        {
            foreach (var name in DatabaseFiles)
            {
                var path = Path.Combine(_databaseDir, name);
                try { if (File.Exists(path)) File.Delete(path); } catch { }
                var backup = Path.Combine(_backupDir!, name);
                if (!File.Exists(backup))
                    continue;
                try
                {
                    File.Copy(backup, path, overwrite: true);
                    File.SetLastWriteTimeUtc(path, File.GetLastWriteTimeUtc(backup));
                }
                catch { }
            }

            try { Directory.Delete(_backupDir!, recursive: true); } catch { }
            if (!_existed)
            {
                try { Directory.Delete(_databaseDir, recursive: true); } catch { }
            }

            return;
        }

        foreach (var created in _createdFiles)
        {
            try { if (File.Exists(created)) File.Delete(created); } catch { }
        }

        foreach (var (path, stamp) in _originalWriteTimes)
        {
            try
            {
                if (File.Exists(path))
                    File.SetLastWriteTimeUtc(path, stamp);
            }
            catch { }
        }
    }

    private static bool IsUnderRoot(string path, string root)
    {
        var fullPath = Path.GetFullPath(path)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var fullRoot = Path.GetFullPath(root)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return fullPath.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            || fullPath.Equals(fullRoot, StringComparison.OrdinalIgnoreCase);
    }
}

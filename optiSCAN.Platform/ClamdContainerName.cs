// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;

namespace optiSCAN.Platform;

/// <summary>
/// Nom du profil AppContainer de clamd.
/// <para>
/// Le SID d'un AppContainer se déduit uniquement de son nom. Avec un nom fixe
/// (« optiSCAN.clamd »), n'importe quel processus pouvait créer son propre profil du même nom,
/// obtenir le même SID, joindre le clamd isolé sur la boucle locale et recevoir les droits
/// accordés à ce SID dans <c>%ProgramData%\optiSCAN</c>. Le nom porte donc un suffixe aléatoire
/// de 128 bits, propre à chaque installation (service) ou à chaque compte (interface),
/// conservé dans un fichier que seul son propriétaire peut lire.
/// </para>
/// </summary>
public static class ClamdContainerName
{
    /// <summary>Ancien nom fixe, conservé pour retirer ses ACE.</summary>
    public const string LegacyName = "optiSCAN.clamd";

    private const string Prefix = "optiSCAN.clamd.";
    private const string FileName = "clamd-container.id";
    private static readonly object Gate = new();
    private static string? _current;

    /// <summary>Nom à utiliser par ce processus ; créé au premier appel. Null si indisponible.</summary>
    public static string? Current()
    {
        lock (Gate)
        {
            if (_current != null)
                return _current;

            var trust = ProcessTrustLevel.Current;
            var local = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "optiSCAN");
            string directory;
            if (trust == ProcessTrust.System)
            {
                if (!OptiScanProgramData.EnsureTrusted())
                    return null;
                directory = OptiScanProgramData.DirectoryPath;
            }
            else if (trust == ProcessTrust.ElevatedAdministrator)
            {
                var elevated = TrustedRoot.ElevatedDirectory;
                if (elevated == null)
                    return null;
                directory = elevated;
            }
            else
            {
                directory = local;
            }

            directory = SessionPaths.ContainerDirectory(
                trust,
                OptiScanProgramData.DirectoryPath,
                trust == ProcessTrust.ElevatedAdministrator ? directory : OptiScanProgramData.DirectoryPath,
                local);

            var path = Path.Combine(directory, FileName);
            var requireTrusted = trust != ProcessTrust.User;
            var existing = ReadValid(path, requireTrusted);
            if (existing != null)
                return _current = existing;

            // Sous la racine élevée, un fichier déjà présent mais non fiable n'est pas écrasé.
            if (trust == ProcessTrust.ElevatedAdministrator && File.Exists(path))
                return null;

            try
            {
                Directory.CreateDirectory(directory);
                var name = Prefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
                File.WriteAllText(path, name);
                return _current = name;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return null;
            }
        }
    }

    /// <summary>
    /// Nom du conteneur du service, lu dans ProgramData sans le créer. Null s'il n'existe pas
    /// encore ou si le fichier n'est pas fiable (propriétaire ou droits étrangers).
    /// </summary>
    public static string? TryReadServiceName() =>
        ReadValid(Path.Combine(OptiScanProgramData.DirectoryPath, FileName), requireTrusted: true);

    public static bool IsValid(string? name) =>
        name != null
        && name.Length == Prefix.Length + 32
        && name.StartsWith(Prefix, StringComparison.Ordinal)
        && name[Prefix.Length..].All(Uri.IsHexDigit);

    private static string? ReadValid(string path, bool requireTrusted)
    {
        try
        {
            if (!File.Exists(path) || new FileInfo(path).Length > 256)
                return null;
            if (requireTrusted && !OptiScanProgramData.IsTrustedFileStrict(path))
                return null;
            var name = File.ReadAllText(path).Trim();
            return IsValid(name) ? name : null;
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return null;
        }
    }

}

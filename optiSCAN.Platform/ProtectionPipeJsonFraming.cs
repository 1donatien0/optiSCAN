// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;

namespace optiSCAN.Platform;

public static class ProtectionPipeJsonFraming
{
    /// <summary>Taille maximale d'un message JSON sur le pipe.</summary>
    public const int DefaultMaxBytes = 1024 * 1024;

    /// <summary>
    /// Lit un message JSON jusqu'à sa fin. La fin d'un objet ou d'un tableau est repérée au fil
    /// des octets reçus (profondeur, chaînes, échappements), en un seul passage : l'ancienne
    /// lecture ré-analysait tout le tampon à chaque bloc, soit jusqu'à 128 analyses d'un message
    /// de 1 Mo envoyé par n'importe quel compte (audit A10). Le format sur le fil ne change pas.
    /// Une valeur racine qui n'est ni un objet ni un tableau est refusée sans analyse. Les octets
    /// reçus après la fermeture sont ignorés. Un message incomplet, y compris à la limite de
    /// taille, rend une chaîne vide.
    /// </summary>
    public static Task<string> ReadJsonPayloadAsync(Stream stream, CancellationToken ct, int maxBytes = DefaultMaxBytes) =>
        ReadJsonPayloadAsync(stream, ReadOnlyMemory<byte>.Empty, ct, maxBytes);

    /// <summary>
    /// Même lecture, en reprenant un premier bloc déjà reçu. Le scanner continue sur ces
    /// octets : le début du message n'est pas relu, et un objet déjà complet est rendu sans
    /// attendre la suite.
    /// </summary>
    public static async Task<string> ReadJsonPayloadAsync(
        Stream stream,
        ReadOnlyMemory<byte> alreadyRead,
        CancellationToken ct,
        int maxBytes = DefaultMaxBytes)
    {
        using var ms = new MemoryStream();
        var buf = new byte[8192];
        var scanner = new JsonEndScanner();

        if (!alreadyRead.IsEmpty)
        {
            var take = Math.Min(alreadyRead.Length, maxBytes);
            ms.Write(alreadyRead.Span[..take]);
            var first = scanner.Feed(alreadyRead.Span[..take]);
            if (first == JsonEndScanner.State.Complete)
                return Encoding.UTF8.GetString(ms.GetBuffer(), 0, scanner.EndIndex + 1);

            if (first == JsonEndScanner.State.Scalar)
                return string.Empty;
        }

        while (ms.Length < maxBytes)
        {
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(TimeSpan.FromSeconds(5));
            var read = await stream.ReadAsync(buf, idle.Token).ConfigureAwait(false);
            if (read <= 0)
                break;

            var before = (int)ms.Length;
            ms.Write(buf, 0, read);
            var state = scanner.Feed(buf.AsSpan(0, read));
            if (state == JsonEndScanner.State.Complete)
            {
                var end = before + scanner.EndIndex + 1;
                return Encoding.UTF8.GetString(ms.GetBuffer(), 0, end);
            }

            // Le protocole n'envoie que des objets. Une autre racine est refusée tout de suite,
            // sans ré-analyser le tampon à chaque bloc.
            if (state == JsonEndScanner.State.Scalar)
                return string.Empty;
        }

        return string.Empty;
    }

    /// <summary>
    /// Repère la fin de la valeur racine d'un flux JSON UTF-8 sans le ré-analyser. Les octets
    /// multioctets UTF-8 sont tous ≥ 0x80 : ils ne peuvent pas être confondus avec les
    /// délimiteurs ASCII suivis ici.
    /// </summary>
    internal sealed class JsonEndScanner
    {
        internal enum State { Pending, Complete, Scalar }

        private int _depth;
        private bool _started;
        private bool _inString;
        private bool _escape;
        private bool _scalar;
        private bool _complete;

        /// <summary>Index, dans le dernier bloc, de l'octet qui ferme la valeur racine.</summary>
        internal int EndIndex { get; private set; } = -1;

        internal State Feed(ReadOnlySpan<byte> data)
        {
            if (_scalar)
                return State.Scalar;
            if (_complete)
                return State.Complete;

            for (var i = 0; i < data.Length; i++)
            {
                var b = data[i];
                if (!_started)
                {
                    if (b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or 0xEF or 0xBB or 0xBF)
                        continue;
                    if (b is not ((byte)'{' or (byte)'['))
                    {
                        _scalar = true;
                        return State.Scalar;
                    }

                    _started = true;
                    _depth = 1;
                    continue;
                }

                if (_inString)
                {
                    if (_escape)
                        _escape = false;
                    else if (b == (byte)'\\')
                        _escape = true;
                    else if (b == (byte)'"')
                        _inString = false;
                    continue;
                }

                switch (b)
                {
                    case (byte)'"':
                        _inString = true;
                        break;
                    case (byte)'{':
                    case (byte)'[':
                        _depth++;
                        break;
                    case (byte)'}':
                    case (byte)']':
                        if (--_depth == 0)
                        {
                            _complete = true;
                            EndIndex = i;
                            return State.Complete;
                        }
                        break;
                }
            }

            return State.Pending;
        }
    }
}

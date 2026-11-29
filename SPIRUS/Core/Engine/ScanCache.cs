using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Vigie.Core.Engine;

/// <summary>
/// Mémoire des fichiers déjà reconnus sains, conservée d'une session à l'autre.
/// Un fichier n'est réanalysé que si son contenu a pu changer (taille, date d'écriture ou date
/// de modification NTFS — cette dernière ne peut pas être remise en arrière par un simple programme)
/// ou si les signatures et les réglages de détection ont changé.
/// Chaque entrée tient en 16 octets : le chemin n'est pas stocké, seulement son empreinte.
/// </summary>
public sealed class ScanCache
{
    private const uint Magic = 0x43535053; // « SPSC »
    private const int Format = 1;
    private const int MaxEntries = 400_000;

    private readonly string _file;
    private readonly object _lock = new();
    private Dictionary<ulong, ulong> _clean = new();
    private ulong _fingerprint;
    private bool _dirty;

    public ScanCache(string file) => _file = file;

    public int Count { get { lock (_lock) return _clean.Count; } }

    /// <summary>Empreinte de tout ce qui influence un verdict ; si elle change, la mémoire est vidée.</summary>
    public void SetFingerprint(ulong fingerprint)
    {
        lock (_lock)
        {
            if (_fingerprint == fingerprint) return;
            _fingerprint = fingerprint;
            if (_clean.Count > 0) { _clean = new(); _dirty = true; }
        }
    }

    public bool IsClean(ulong key, ulong stamp)
    {
        lock (_lock) return _clean.TryGetValue(key, out var s) && s == stamp;
    }

    public void MarkClean(ulong key, ulong stamp)
    {
        lock (_lock)
        {
            if (_clean.Count >= MaxEntries && !_clean.ContainsKey(key)) _clean.Clear();
            _clean[key] = stamp;
            _dirty = true;
        }
    }

    public void Forget(ulong key)
    {
        lock (_lock) if (_clean.Remove(key)) _dirty = true;
    }

    public void Clear()
    {
        lock (_lock) { if (_clean.Count > 0) _dirty = true; _clean = new(); }
    }

    // ------------------------------------------------------------ disque

    public void Load(ulong fingerprint)
    {
        lock (_lock)
        {
            _fingerprint = fingerprint;
            _clean = new();
            try
            {
                if (!File.Exists(_file)) return;
                using var br = new BinaryReader(new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16));
                if (br.ReadUInt32() != Magic || br.ReadInt32() != Format || br.ReadUInt64() != fingerprint) return;
                int n = br.ReadInt32();
                if (n < 0 || n > MaxEntries) return;
                var map = new Dictionary<ulong, ulong>(n);
                for (int i = 0; i < n; i++) map[br.ReadUInt64()] = br.ReadUInt64();
                _clean = map;
            }
            catch { _clean = new(); }
        }
    }

    public void Save()
    {
        KeyValuePair<ulong, ulong>[] entries;
        ulong fingerprint;
        lock (_lock)
        {
            if (!_dirty) return;
            entries = _clean.ToArray();
            fingerprint = _fingerprint;
            _dirty = false;
        }
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            var tmp = _file + "." + Environment.ProcessId + ".tmp";
            using (var bw = new BinaryWriter(new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16)))
            {
                bw.Write(Magic);
                bw.Write(Format);
                bw.Write(fingerprint);
                bw.Write(entries.Length);
                foreach (var e in entries) { bw.Write(e.Key); bw.Write(e.Value); }
            }
            File.Move(tmp, _file, true);
        }
        catch { lock (_lock) _dirty = true; }
    }

    // ------------------------------------------------------------ empreintes

    public static ulong PathKey(string fullPath)
    {
        ulong h = 14695981039346656037UL;
        foreach (var ch in fullPath)
        {
            h ^= char.ToUpperInvariant(ch);
            h *= 1099511628211UL;
        }
        return Mix(h);
    }

    public static ulong Combine(ulong a, ulong b) => Mix(a ^ (b + 0x9E3779B97F4A7C15UL + (a << 6) + (a >> 2)));

    public static ulong Combine(ulong a, string s)
    {
        foreach (var ch in s ?? "") a = Combine(a, ch);
        return Combine(a, (ulong)(s?.Length ?? 0));
    }

    private static ulong Mix(ulong z)
    {
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
        return z ^ (z >> 31);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileBasicInfo
    {
        public long CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
        public uint FileAttributes;
        private uint _padding;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, out FileBasicInfo info, int size);

    /// <summary>Tampon d'état du fichier ouvert : taille, date d'écriture et date de modification NTFS.</summary>
    public static ulong Stamp(SafeFileHandle handle, long length)
    {
        ulong s = Combine(0x5350495255UL, (ulong)length);
        if (GetFileInformationByHandleEx(handle, 0 /* FileBasicInfo */, out var info, Marshal.SizeOf<FileBasicInfo>()))
            s = Combine(Combine(Combine(s, (ulong)info.LastWriteTime), (ulong)info.ChangeTime), (ulong)info.CreationTime);
        else s = Combine(s, (ulong)DateTime.UtcNow.Ticks); // inconnu : jamais considéré comme déjà vu
        return s;
    }
}

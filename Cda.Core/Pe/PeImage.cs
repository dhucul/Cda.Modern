using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Cda.Core.Pe
{
    public enum PeMachine : ushort
    {
        Unknown = 0,
        I386 = 0x014C,
        Amd64 = 0x8664,
        Arm64 = 0xAA64,
    }

    public sealed class PeExport
    {
        public uint Rva;             // function RVA (0 if forwarder)
        public ushort Ordinal;
        public string? Name;         // null for export-by-ordinal-only
        public string? ForwarderTo;  // set when the export forwards to another DLL
        public bool IsForwarder => ForwarderTo != null;
    }

    public sealed class PeImport
    {
        public string ModuleName = "";
        public string? Name;     // null when imported by ordinal
        public ushort Ordinal;
        public uint IatRva;      // slot in the Import Address Table
        public bool ByOrdinal => Name == null;
    }

    public sealed class PeSection
    {
        public string Name = "";
        public uint VirtualSize;
        public uint VirtualAddress;
        public uint RawSize;
        public uint RawPointer;
        public uint Characteristics;
    }

    /// <summary>
    /// A managed PE/COFF reader supporting both PE32 (0x10B) and PE32+ (0x20B),
    /// over either an on-disk file image or a memory-mapped (loaded) image. This
    /// replaces the legacy hand-rolled header structs and the export/import
    /// walkers in <c>Function_Debugger.Classes</c>, widened for 64-bit targets.
    ///
    /// All addresses returned to callers are absolute (ImageBase + RVA) when
    /// <see cref="ActualBase"/> is supplied, otherwise RVAs.
    /// </summary>
    public sealed class PeImage
    {
        private readonly byte[] _data;
        private readonly bool _mapped;       // true: RVA == file offset (loaded image)

        public bool Is64Bit { get; private set; }
        public PeMachine Machine { get; private set; }
        public ulong PreferredImageBase { get; private set; }
        public ulong ActualBase { get; private set; }   // base where the image actually lives
        public uint EntryPointRva { get; private set; }
        public uint SizeOfImage { get; private set; }

        public IReadOnlyList<PeSection> Sections => _sections;
        private readonly List<PeSection> _sections = new();

        // Data directory entries [rva, size], indexed by DataDirectory enum.
        private readonly (uint Rva, uint Size)[] _dirs = new (uint, uint)[16];

        private int _optionalHeaderOffset;
        internal uint SizeOfHeaders { get; private set; }
        private long? _headerOnlyFileLength;

        public enum DataDirectory { Export = 0, Import = 1, Resource = 2, Exception = 3, BaseReloc = 5, Debug = 6, Iat = 12, ComDescriptor = 14 }

        /// <summary>
        /// True if this is a managed (.NET / CLI) image — i.e. it has a COM descriptor
        /// (CLR header) in optional-header data directory 14. A managed image's
        /// executable sections hold IL + metadata (plus a tiny native startup stub),
        /// NOT native x86/x64 code, so the native call-site scan must be skipped for it
        /// (it would decode metadata as garbage instructions). Its methods are surfaced
        /// through the managed path (System.Reflection.Metadata / ILSpy) instead.
        /// </summary>
        public bool IsManaged => GetDirectory(DataDirectory.ComDescriptor).Rva != 0;

        private PeImage(byte[] data, bool mapped, ulong actualBase)
        {
            _data = data;
            _mapped = mapped;
            ActualBase = actualBase;
        }

        public static PeImage FromFile(byte[] fileBytes)
        {
            ArgumentNullException.ThrowIfNull(fileBytes);
            var img = new PeImage(fileBytes, mapped: false, actualBase: 0);
            img.Parse();
            img.ActualBase = img.PreferredImageBase;
            return img;
        }

        /// <summary>Read the complete PE headers while keeping section bodies on disk.</summary>
        public static PeImage FromFileHeaders(Stream file)
        {
            ArgumentNullException.ThrowIfNull(file);
            long length = file.Length;
            file.Position = 0;
            Span<byte> dos = stackalloc byte[64];
            file.ReadExactly(dos);
            if (BinaryPrimitives.ReadUInt16LittleEndian(dos) != 0x5A4D)
                throw new BadImageFormatException("Missing MZ signature.");
            int peOffset = BinaryPrimitives.ReadInt32LittleEndian(dos[0x3C..]);
            if (peOffset <= 0 || peOffset > length - 24)
                throw new BadImageFormatException("Invalid PE header offset.");
            file.Position = peOffset;
            Span<byte> coff = stackalloc byte[24];
            file.ReadExactly(coff);
            if (BinaryPrimitives.ReadUInt32LittleEndian(coff) != 0x4550)
                throw new BadImageFormatException("Missing PE signature.");
            int sections = BinaryPrimitives.ReadUInt16LittleEndian(coff[6..]);
            int optional = BinaryPrimitives.ReadUInt16LittleEndian(coff[20..]);
            int remaining = optional + sections * 40;
            if (remaining > length - file.Position)
                throw new BadImageFormatException("Truncated PE headers.");
            byte[] header = new byte[24 + remaining];
            coff.CopyTo(header);
            file.ReadExactly(header.AsSpan(24));
            var image = new PeImage(header, mapped: false, actualBase: 0) { _headerOnlyFileLength = length };
            image.ParseNtHeaders(0);
            image.ActualBase = image.PreferredImageBase;
            return image;
        }

        /// <summary>Parse an image already mapped into memory at <paramref name="baseAddress"/>.</summary>
        public static PeImage FromMappedImage(byte[] mappedBytes, ulong baseAddress)
        {
            ArgumentNullException.ThrowIfNull(mappedBytes);
            var img = new PeImage(mappedBytes, mapped: true, actualBase: baseAddress);
            img.Parse();
            return img;
        }

        // IMAGE_DLLCHARACTERISTICS_* ASLR opt-in flags (live in DllCharacteristics).
        public const ushort DllCharacteristicsHighEntropyVa = 0x0020;
        public const ushort DllCharacteristicsDynamicBase = 0x0040;

        /// <summary>The image's DllCharacteristics flags (the ASLR/DEP/CFG opt-ins).</summary>
        public ushort DllCharacteristics => U16(_optionalHeaderOffset + 0x46);

        /// <summary>
        /// Clear the ASLR opt-in bits (DYNAMIC_BASE + HIGH_ENTROPY_VA) directly in a
        /// raw PE <i>file</i> image — the equivalent of linking <c>/DYNAMICBASE:NO</c> —
        /// so the loader maps it at its preferred ImageBase (no entropy) every run,
        /// giving reproducible module bases. Edits <paramref name="fileImage"/> in
        /// place and returns true iff it parsed and at least one bit was actually
        /// cleared (false if it's already non-ASLR, or not a PE). For the preferred
        /// base to actually be honored, system-wide mandatory ASLR (force-relocate)
        /// must be off. DllCharacteristics sits at the same optional-header offset
        /// (0x46) in both PE32 and PE32+.
        /// </summary>
        public static bool TryStripAslr(byte[] fileImage)
        {
            PeImage pe;
            try { pe = FromFile(fileImage); }
            catch { return false; }
            int off = pe._optionalHeaderOffset + 0x46;
            if (off + 2 > fileImage.Length) return false;
            ushort cur = BinaryPrimitives.ReadUInt16LittleEndian(fileImage.AsSpan(off));
            ushort stripped = (ushort)(cur & ~(DllCharacteristicsDynamicBase | DllCharacteristicsHighEntropyVa));
            if (stripped == cur) return false;
            BinaryPrimitives.WriteUInt16LittleEndian(fileImage.AsSpan(off), stripped);
            return true;
        }

        public ulong RvaToVa(uint rva)
        {
            if (rva > ulong.MaxValue - ActualBase)
                throw new BadImageFormatException("RVA overflows the image address space.");
            return ActualBase + rva;
        }

        /// <summary>
        /// The raw [RVA, size] of a data directory entry (e.g. Export, Import,
        /// Exception/.pdata). Returns (0, 0) when the image has no such directory.
        /// </summary>
        public (uint Rva, uint Size) GetDirectory(DataDirectory dir)
        {
            int i = (int)dir;
            return (uint)i < (uint)_dirs.Length ? _dirs[i] : (0u, 0u);
        }

        /// <summary>
        /// Convert an absolute VA to a file offset, for navigating a file-backed
        /// view to a function. Returns false if the VA is outside the image or
        /// falls in a region with no raw backing.
        /// </summary>
        public bool TryVaToFileOffset(ulong va, out uint offset)
        {
            offset = 0;
            if (va < ActualBase) return false;
            ulong delta = va - ActualBase;
            if (delta > uint.MaxValue) return false;
            long raw = MapRva((uint)delta, _headerOnlyFileLength ?? _data.LongLength);
            if (raw < 0 || raw > uint.MaxValue) return false;
            offset = (uint)raw;
            return true;
        }

        public bool IsExecutableRva(uint rva)
        {
            if (rva >= SizeOfImage) return false;
            foreach (var section in _sections)
            {
                ulong length = section.VirtualSize != 0 ? section.VirtualSize : section.RawSize;
                if ((section.Characteristics & 0x20000000) != 0 && rva >= section.VirtualAddress &&
                    (ulong)rva - section.VirtualAddress < length) return true;
            }
            return false;
        }

        private int RvaToOffset(uint rva)
        {
            if (_headerOnlyFileLength.HasValue) return -1;
            long offset = MapRva(rva, _data.LongLength);
            return offset >= 0 && offset <= int.MaxValue ? (int)offset : -1;
        }

        private long MapRva(uint rva, long length) => MapRva(rva, length, out _);

        private int Available(uint rva)
        {
            if (_headerOnlyFileLength.HasValue || rva == 0) return 0;
            MapRva(rva, _data.LongLength, out long available);
            return (int)available;
        }

        private long MapRva(uint rva, long length, out long available)
        {
            available = 0;
            if (_mapped)
            {
                available = Math.Max(0L, Math.Min(length, SizeOfImage) - rva);
                return available > 0 ? rva : -1;
            }

            foreach (var s in _sections)
            {
                ulong extent = Math.Max(s.VirtualSize, s.RawSize);
                if (rva < s.VirtualAddress || (ulong)rva - s.VirtualAddress >= extent)
                    continue;

                ulong delta = (ulong)rva - s.VirtualAddress;
                if (delta >= s.RawSize) return -1; // virtual zero-fill has no file backing
                ulong raw = (ulong)s.RawPointer + delta;
                if (raw >= (ulong)length) return -1;
                available = (long)Math.Min((ulong)length - raw, s.RawSize - delta);
                return (long)raw;
            }
            // Headers region (rva below first section) maps 1:1 in the file too.
            if (rva < SizeOfHeaders &&
                rva < (ulong)length)
            {
                available = Math.Min(length, SizeOfHeaders) - rva;
                return rva;
            }
            return -1;
        }

        private ushort U16(int off) => BinaryPrimitives.ReadUInt16LittleEndian(_data.AsSpan(off));
        private uint U32(int off) => BinaryPrimitives.ReadUInt32LittleEndian(_data.AsSpan(off));
        private ulong U64(int off) => BinaryPrimitives.ReadUInt64LittleEndian(_data.AsSpan(off));
        private bool HasRange(long offset, long count) =>
            offset >= 0 && count >= 0 && offset <= _data.LongLength - count;

        private void Parse()
        {
            if (_data.Length < 0x40 || U16(0) != 0x5A4D) // 'MZ'
                throw new BadImageFormatException("Not a DOS/PE image (missing MZ).");

            int peOff = (int)U32(0x3C);
            if (peOff <= 0 || peOff > _data.Length - 24 || U32(peOff) != 0x00004550) // 'PE\0\0'
                throw new BadImageFormatException("Missing PE signature.");

            ParseNtHeaders(peOff);
        }

        private void ParseNtHeaders(int peOff)
        {
            int coff = peOff + 4;
            Machine = (PeMachine)U16(coff);
            ushort numSections = U16(coff + 2);
            ushort optSize = U16(coff + 16);
            _optionalHeaderOffset = coff + 20;
            int optionalEnd = _optionalHeaderOffset + optSize;
            if (optionalEnd < _optionalHeaderOffset || optionalEnd > _data.Length || optSize < 2)
                throw new BadImageFormatException("Truncated optional header.");

            ushort magic = U16(_optionalHeaderOffset);
            Is64Bit = magic == 0x20B;
            if (magic != 0x10B && magic != 0x20B)
                throw new BadImageFormatException($"Unknown optional header magic 0x{magic:X}.");

            int minimumOptionalSize = Is64Bit ? 112 : 96;
            if (optSize < minimumOptionalSize)
                throw new BadImageFormatException("Optional header is too small.");

            EntryPointRva = U32(_optionalHeaderOffset + 16);
            SizeOfHeaders = U32(_optionalHeaderOffset + 60);

            int dirCountOffset;
            if (Is64Bit)
            {
                PreferredImageBase = U64(_optionalHeaderOffset + 24);
                SizeOfImage = U32(_optionalHeaderOffset + 56);
                dirCountOffset = _optionalHeaderOffset + 108;
            }
            else
            {
                PreferredImageBase = U32(_optionalHeaderOffset + 28);
                SizeOfImage = U32(_optionalHeaderOffset + 56);
                dirCountOffset = _optionalHeaderOffset + 92;
            }

            uint numDirs = U32(dirCountOffset);
            int dirOff = dirCountOffset + 4;
            int availableDirs = Math.Max(0, (optionalEnd - dirOff) / 8);
            for (int i = 0; i < 16 && i < numDirs && i < availableDirs; i++)
            {
                _dirs[i] = (U32(dirOff + i * 8), U32(dirOff + i * 8 + 4));
            }

            int secOff = _optionalHeaderOffset + optSize;
            if (!_mapped && !HasRange(secOff, (long)numSections * 40))
                throw new BadImageFormatException("Truncated PE section table.");
            for (int i = 0; i < numSections; i++)
            {
                long sectionOffset = (long)secOff + (long)i * 40;
                if (!HasRange(sectionOffset, 40)) break;
                int o = (int)sectionOffset;
                var s = new PeSection
                {
                    Name = ReadFixedAscii(o, 8),
                    VirtualSize = U32(o + 8),
                    VirtualAddress = U32(o + 12),
                    RawSize = U32(o + 16),
                    RawPointer = U32(o + 20),
                    Characteristics = U32(o + 36),
                };
                _sections.Add(s);
            }
        }

        private string ReadFixedAscii(int off, int len)
        {
            int end = off;
            while (end < off + len && end < _data.Length && _data[end] != 0) end++;
            return Encoding.ASCII.GetString(_data, off, end - off);
        }

        private string ReadCString(uint rva, int max = 512)
        {
            int o = RvaToOffset(rva);
            if (o < 0) return "";
            var sb = new StringBuilder();
            int limit = Math.Min(max, Available(rva));
            for (int i = 0; i < limit; i++)
            {
                byte b = _data[o + i];
                if (b == 0) break;
                sb.Append((char)b);
            }
            return sb.ToString();
        }

        /// <summary>Parse the export directory (named and ordinal exports, forwarders).</summary>
        public List<PeExport> ReadExports()
        {
            var result = new List<PeExport>();
            var (expRva, expSize) = _dirs[(int)DataDirectory.Export];
            if (expRva == 0 || expSize < 40) return result;

            int dir = RvaToOffset(expRva);
            if (Available(expRva) < 40) return result;

            uint ordinalBase = U32(dir + 16);
            uint numFunctions = U32(dir + 20);
            uint numNames = U32(dir + 24);
            uint addrFuncs = U32(dir + 28);
            uint addrNames = U32(dir + 32);
            uint addrOrdinals = U32(dir + 36);

            int funcsOff = RvaToOffset(addrFuncs);
            int namesOff = addrNames != 0 ? RvaToOffset(addrNames) : -1;
            int ordsOff = addrOrdinals != 0 ? RvaToOffset(addrOrdinals) : -1;
            if (funcsOff < 0) return result;
            int maxFunctions = Available(addrFuncs) / 4;
            numFunctions = Math.Min(numFunctions, (uint)maxFunctions);

            // Map ordinal-index -> name (only some functions are named).
            var nameByIndex = new Dictionary<int, string>();
            if (namesOff >= 0 && ordsOff >= 0)
            {
                int maxNames = Math.Min(
                    Available(addrNames) / 4,
                    Available(addrOrdinals) / 2);
                numNames = Math.Min(numNames, (uint)maxNames);
                for (int i = 0; i < (int)numNames; i++)
                {
                    uint nameRva = U32(namesOff + i * 4);
                    ushort ord = U16(ordsOff + i * 2);
                    if (ord < numFunctions)
                        nameByIndex[ord] = ReadCString(nameRva);
                }
            }

            ulong expEnd = (ulong)expRva + expSize;
            for (int i = 0; i < (int)numFunctions; i++)
            {
                uint funcRva = U32(funcsOff + i * 4);
                if (funcRva == 0) continue;
                ulong ordinalValue = (ulong)ordinalBase + (uint)i;
                if (ordinalValue > ushort.MaxValue) continue;

                var ex = new PeExport
                {
                    Ordinal = (ushort)ordinalValue,
                    Rva = funcRva,
                };
                if (nameByIndex.TryGetValue(i, out var nm)) ex.Name = nm;

                // A forwarder's "RVA" points inside the export directory to a
                // "Dll.Func" string instead of code.
                if (funcRva >= expRva && (ulong)funcRva < expEnd)
                    ex.ForwarderTo = ReadCString(funcRva);

                result.Add(ex);
            }
            return result;
        }

        /// <summary>Standard resource type ids (the low ids Windows reserves).</summary>
        public const uint RT_DIALOG = 5;

        /// <summary>
        /// Return the raw bytes of a resource identified by <paramref name="type"/> and an
        /// integer <paramref name="id"/> (e.g. RT_DIALOG=5 and a dialog's resource id), or
        /// null if the image has no resource directory or no such resource. Walks the
        /// three-level directory (type → name/id → language) and returns the first
        /// language's data.
        /// </summary>
        public byte[]? ReadResourceById(uint type, uint id) => ReadResource(type, id, null);

        /// <summary>
        /// Return the raw bytes of a resource identified by <paramref name="type"/> and a
        /// string <paramref name="name"/> (compared case-insensitively, as the loader
        /// does), or null if absent.
        /// </summary>
        public byte[]? ReadResourceByName(uint type, string name) => ReadResource(type, 0, name);

        private byte[]? ReadResource(uint type, uint id, string? name)
        {
            var (resRva, resSize) = _dirs[(int)DataDirectory.Resource];
            if (resRva == 0 || resSize == 0) return null;
            int baseOff = RvaToOffset(resRva);
            if (baseOff < 0 || resSize > Available(resRva)) return null;
            int resEnd = checked(baseOff + (int)resSize);

            // Level 1: type (an integer id, e.g. RT_DIALOG). Level 2: the requested
            // name/id. Both must be sub-directories.
            int typeDir = FindResourceDir(baseOff, resEnd, baseOff, type, null);
            if (typeDir < 0) return null;
            int nameDir = FindResourceDir(baseOff, resEnd, typeDir, id, name);
            if (nameDir < 0) return null;

            // Level 3: language — take the first entry, whose OffsetToData points at an
            // IMAGE_RESOURCE_DATA_ENTRY (leaf; high bit clear).
            int leaf = FirstResourceLeaf(baseOff, resEnd, nameDir);
            if (leaf < 0 || leaf > resEnd - 16) return null;

            uint dataRva = U32(leaf);        // an RVA, even in a file image
            uint size = U32(leaf + 4);
            if (size == 0 || size > 16u * 1024 * 1024) return null;
            int off = RvaToOffset(dataRva);
            if (off < 0 || size > Available(dataRva)) return null;

            var bytes = new byte[size];
            Array.Copy(_data, off, bytes, 0, (int)size);
            return bytes;
        }

        // Find a sub-directory entry in the resource directory at <dirOff> matching either
        // an integer <id> (when <name> is null) or a string <name>. Entry offsets are
        // relative to the resource-directory base <resBase>. Returns the matched
        // sub-directory's offset, or -1.
        private int FindResourceDir(int resBase, int resEnd, int dirOff, uint id, string? name)
        {
            if (!HasRange(dirOff, 16) || dirOff + 16 > resEnd) return -1;
            int numNamed = U16(dirOff + 12);
            int numId = U16(dirOff + 14);
            int total = numNamed + numId;
            int entries = dirOff + 16;
            if ((long)entries + (long)total * 8 > resEnd) return -1;
            for (int i = 0; i < total; i++)
            {
                int e = entries + i * 8;
                if (e + 8 > _data.Length) break;
                uint nameField = U32(e);
                uint offField = U32(e + 4);
                bool isNamed = (nameField & 0x80000000) != 0;

                bool match;
                if (name != null)
                    match = isNamed && TryResourceOffset(resBase, resEnd, nameField, out int nameOff) &&
                            ResourceNameEquals(nameOff, resEnd, name);
                else
                    match = !isNamed && nameField == id;
                if (!match) continue;

                if ((offField & 0x80000000) == 0) return -1; // expected a sub-directory here
                return TryResourceOffset(resBase, resEnd, offField, out int child) ? child : -1;
            }
            return -1;
        }

        // The first entry of a resource sub-directory as a leaf (data-entry) offset. Used
        // for the language level, where any language's data serves for a caption.
        private int FirstResourceLeaf(int resBase, int resEnd, int dirOff)
        {
            if (!HasRange(dirOff, 16) || dirOff + 16 > resEnd) return -1;
            int total = U16(dirOff + 12) + U16(dirOff + 14);
            if (total <= 0) return -1;
            int e = dirOff + 16;
            if (!HasRange(e, 8) || e + 8 > resEnd) return -1;
            uint offField = U32(e + 4);
            if ((offField & 0x80000000) != 0) return -1; // still a sub-directory, not a leaf
            return TryResourceOffset(resBase, resEnd, offField, out int leaf) ? leaf : -1;
        }

        // Compare a resource-directory name entry (a WORD length-prefixed, non-terminated
        // UTF-16 run at <off>, relative to the image) against <name>, case-insensitively.
        private static bool TryResourceOffset(int resBase, int resEnd, uint field, out int offset)
        {
            long candidate = (long)resBase + (field & 0x7FFFFFFF);
            if (candidate < resBase || candidate >= resEnd || candidate > int.MaxValue)
            {
                offset = -1;
                return false;
            }
            offset = (int)candidate;
            return true;
        }

        private bool ResourceNameEquals(int off, int resEnd, string name)
        {
            if (!HasRange(off, 2) || off + 2 > resEnd) return false;
            int len = U16(off);
            if (len == 0 || (long)off + 2L + (long)len * 2 > resEnd) return false;
            var chars = new char[len];
            for (int i = 0; i < len; i++) chars[i] = (char)U16(off + 2 + i * 2);
            return string.Equals(new string(chars), name, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Parse the import descriptors and their thunks (by name and ordinal).</summary>
        public List<PeImport> ReadImports()
        {
            var result = new List<PeImport>();
            var (impRva, impSize) = _dirs[(int)DataDirectory.Import];
            if (impRva == 0 || impSize < 20) return result;

            int descOff = RvaToOffset(impRva);
            if (descOff < 0) return result;
            long importEnd = (long)descOff + Math.Min(impSize, (uint)Available(impRva));

            int ptr = Is64Bit ? 8 : 4;
            ulong ordinalFlag = Is64Bit ? 0x8000000000000000UL : 0x80000000UL;

            const int MaxImportsTotal = 500_000;
            for (long o64 = descOff; o64 <= importEnd - 20 && result.Count < MaxImportsTotal; o64 += 20)
            {
                int o = (int)o64;

                uint origThunk = U32(o);
                uint nameRva = U32(o + 12);
                uint firstThunk = U32(o + 16);
                if (origThunk == 0 && firstThunk == 0 && nameRva == 0) break; // terminator

                string dll = ReadCString(nameRva);
                uint lookupRva = origThunk != 0 ? origThunk : firstThunk;
                int lookupOff = RvaToOffset(lookupRva);
                int iatOff = RvaToOffset(firstThunk);
                if (lookupOff < 0 || iatOff < 0) continue;

                const int MaxThunksPerDescriptor = 65_536;
                int maxThunks = Math.Min(Math.Min(Available(lookupRva), Available(firstThunk)) / ptr, MaxThunksPerDescriptor);
                for (int t = 0; t < maxThunks && result.Count < MaxImportsTotal; t++)
                {
                    int thunkOff = lookupOff + t * ptr;
                    ulong thunk = Is64Bit ? U64(thunkOff) : U32(thunkOff);
                    if (thunk == 0) break;
                    ulong iatRva64 = (ulong)firstThunk + (ulong)t * (uint)ptr;
                    if (iatRva64 > uint.MaxValue) break;

                    var imp = new PeImport
                    {
                        ModuleName = dll,
                        IatRva = (uint)iatRva64,
                    };
                    if ((thunk & ordinalFlag) != 0)
                    {
                        imp.Ordinal = (ushort)(thunk & 0xFFFF);
                    }
                    else
                    {
                        ulong byNameValue = thunk & ~ordinalFlag;
                        if (byNameValue > uint.MaxValue) continue;
                        uint byNameRva = (uint)byNameValue;
                        int byNameOff = RvaToOffset(byNameRva);
                        if (byNameOff < 0 || Available(byNameRva) < 3 || byNameRva > uint.MaxValue - 2) continue;
                        imp.Name = ReadCString(byNameRva + 2); // skip 2-byte Hint
                    }
                    result.Add(imp);
                }
            }
            return result;
        }
    }
}

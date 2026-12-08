using System;
using System.Collections.Generic;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Threading;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Disassembler;
using ICSharpCode.Decompiler.Metadata;

namespace Cda.Managed
{
    /// <summary>One method in a managed image (a browse entry in the function list).</summary>
    public sealed class ManagedMethod
    {
        public string Name = "";
        public string TypeName = "";
        public string FullName = "";  // Type.Method
        public int Token;             // metadata token (0x06xxxxxx)
        public uint BodyRva;          // IL body RVA (0 for abstract / pinvoke / no body)
        internal MethodDefinitionHandle Handle;
    }

    /// <summary>An embedded or linked manifest resource.</summary>
    public sealed class ManagedResourceInfo
    {
        public string Name = "";
        public bool Embedded;   // true: bytes live in this file (extractable)
        public int Size;        // uncompressed size for an embedded resource, else 0
    }

    /// <summary>
    /// Static view of a managed (.NET / CLI) assembly: enumerate its methods
    /// (name + metadata token + IL-body RVA), render a selected method's IL and
    /// decompiled C# (ILSpy's decompiler), and enumerate/extract embedded resources.
    ///
    /// This is the counterpart to the native <c>CallSiteScanner</c> discovery for a
    /// managed image, whose <c>.text</c> is IL + metadata and would decode as garbage
    /// through Iced. It touches no live process — it is purely a file view.
    /// </summary>
    public sealed class ManagedImage : IDisposable
    {
        private readonly PEFile _peFile;
        private readonly CSharpDecompiler _decompiler;
        private readonly List<ManagedMethod> _methods = new();
        private readonly List<ManagedResourceInfo> _resources = new();

        public string AssemblyName { get; }
        public IReadOnlyList<ManagedMethod> Methods => _methods;
        public IReadOnlyList<ManagedResourceInfo> Resources => _resources;

        private ManagedImage(PEFile peFile, CSharpDecompiler decompiler, string asmName)
        {
            _peFile = peFile;
            _decompiler = decompiler;
            AssemblyName = asmName;
        }

        /// <summary>Open a managed assembly from disk for static browsing.</summary>
        public static ManagedImage Load(string path)
        {
            // PrefetchEntireImage buffers the whole file in memory, so if anything after
            // this throws the PEFile must be disposed or that buffer leaks (the caller
            // swallows the throw and falls back to the native scan).
            var peFile = new PEFile(path, PEStreamOptions.PrefetchEntireImage);
            try
            {
                string tfm = "";
                try { tfm = peFile.DetectTargetFrameworkId() ?? ""; } catch { /* best effort */ }
                var resolver = new UniversalAssemblyResolver(path, throwOnError: false, tfm);
                var settings = new DecompilerSettings { ThrowOnAssemblyResolveErrors = false };
                var decompiler = new CSharpDecompiler(peFile, resolver, settings);

                var md = peFile.Metadata;
                string asmName;
                try { asmName = md.IsAssembly ? md.GetString(md.GetAssemblyDefinition().Name) : peFile.Name; }
                catch { asmName = peFile.Name; }

                var img = new ManagedImage(peFile, decompiler, asmName);
                img.EnumerateMethods(md);
                img.EnumerateResources(md);
                return img;
            }
            catch
            {
                peFile.Dispose();
                throw;
            }
        }

        private void EnumerateMethods(MetadataReader md)
        {
            foreach (var mh in md.MethodDefinitions)
            {
                MethodDefinition m;
                try { m = md.GetMethodDefinition(mh); } catch { continue; }

                string name;
                string typeName;
                try
                {
                    name = md.GetString(m.Name);
                    typeName = DeclaringTypeName(md, m.GetDeclaringType());
                }
                catch { continue; }

                _methods.Add(new ManagedMethod
                {
                    Name = name,
                    TypeName = typeName,
                    FullName = typeName.Length > 0 ? typeName + "." + name : name,
                    Token = MetadataTokens.GetToken(mh),
                    BodyRva = (uint)m.RelativeVirtualAddress,
                    Handle = mh,
                });
            }

            _methods.Sort((a, b) =>
            {
                int c = string.CompareOrdinal(a.TypeName, b.TypeName);
                return c != 0 ? c : string.CompareOrdinal(a.Name, b.Name);
            });
        }

        private static string DeclaringTypeName(MetadataReader md, TypeDefinitionHandle handle)
        {
            var type = md.GetTypeDefinition(handle);
            string name = md.GetString(type.Name);
            if (type.IsNested)
            {
                var parts = new Stack<string>();
                var seen = new HashSet<TypeDefinitionHandle>();
                while (type.IsNested)
                {
                    if (!seen.Add(handle)) throw new BadImageFormatException("Cycle in nested types.");
                    parts.Push(name);
                    handle = type.GetDeclaringType();
                    type = md.GetTypeDefinition(handle);
                    name = md.GetString(type.Name);
                }
                name += "+" + string.Join("+", parts);
            }
            string ns = md.GetString(type.Namespace);
            return ns.Length == 0 ? name : ns + "." + name;
        }

        private void EnumerateResources(MetadataReader md)
        {
            foreach (var rh in md.ManifestResources)
            {
                ManifestResource r;
                try { r = md.GetManifestResource(rh); } catch { continue; }
                bool embedded = r.Implementation.IsNil; // no external Implementation ⇒ bytes are in this file
                _resources.Add(new ManagedResourceInfo
                {
                    Name = md.GetString(r.Name),
                    Embedded = embedded,
                    Size = embedded ? TryResourceLength(r) : 0,
                });
            }
        }

        /// <summary>Decompiled C# for one method (best effort; never throws).</summary>
        public string DecompileCSharp(ManagedMethod m)
        {
            try { return _decompiler.DecompileAsString(new EntityHandle[] { m.Handle }); }
            catch (Exception ex) { return "// C# decompilation failed: " + ex.Message; }
        }

        /// <summary>IL disassembly for one method (best effort; never throws).</summary>
        public string DisassembleIL(ManagedMethod m)
        {
            try
            {
                var output = new PlainTextOutput();
                var dis = new ReflectionDisassembler(output, CancellationToken.None);
                dis.DisassembleMethod(_peFile, m.Handle);
                return output.ToString() ?? "";
            }
            catch (Exception ex) { return "// IL disassembly failed: " + ex.Message; }
        }

        /// <summary>Extract an embedded resource's raw bytes, or null if not embedded/found.</summary>
        public byte[]? ExtractResource(string name)
        {
            var md = _peFile.Metadata;
            foreach (var rh in md.ManifestResources)
            {
                ManifestResource r;
                try { r = md.GetManifestResource(rh); } catch { continue; }
                if (!r.Implementation.IsNil || md.GetString(r.Name) != name) continue;
                try
                {
                    if (!TryResourceData(r, out var reader)) return null;
                    return reader.ReadBytes(reader.RemainingBytes);
                }
                catch { return null; }
            }
            return null;
        }

        private int TryResourceLength(ManifestResource r)
        {
            try
            {
                return TryResourceData(r, out var reader) ? reader.RemainingBytes : 0;
            }
            catch { return 0; }
        }

        private bool TryResourceData(ManifestResource resource, out BlobReader reader)
        {
            reader = default;
            var directory = _peFile.Reader.PEHeaders.CorHeader?.ResourcesDirectory;
            if (directory == null || directory.Value.RelativeVirtualAddress == 0) return false;
            var block = _peFile.Reader.GetSectionData(directory.Value.RelativeVirtualAddress);
            int size = directory.Value.Size;
            if (size < sizeof(int) || size > block.Length ||
                resource.Offset < 0 || resource.Offset > size - sizeof(int)) return false;
            int start = (int)resource.Offset;
            int length = block.GetReader(start, sizeof(int)).ReadInt32();
            start += sizeof(int);
            if (length < 0 || length > size - start) return false;
            reader = block.GetReader(start, length);
            return true;
        }

        public void Dispose() => _peFile.Dispose();
    }
}

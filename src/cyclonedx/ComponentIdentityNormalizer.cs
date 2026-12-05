// This file is part of CycloneDX CLI Tool
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OWASP Foundation. All Rights Reserved.
using System;
using System.Collections.Generic;
using System.Text;
using CycloneDX.Models;
using CycloneDX.Cli.Models;

namespace CycloneDX.Cli
{
    /// <summary>
    /// Normalizes component identifiers (purl, CPE, group/name/version) into
    /// canonical forms so that the same component written with different
    /// identifier spellings maps to a single equivalence class.
    /// </summary>
    internal static class ComponentIdentityNormalizer
    {
        internal const string SourcePurl = "purl";
        internal const string SourceCpe = "cpe";
        internal const string SourceNameVersion = "name-version";
        internal const string SourcePreserved = "preserved";

        /// <summary>
        /// Returns the canonical form of a Package URL, or null if the purl
        /// can not be parsed. Canonicalization rules:
        /// scheme and type are lowercased, namespace and name are percent
        /// decoded and lowercased, empty namespace segments are removed,
        /// qualifiers with empty values are dropped and the remaining
        /// qualifiers are sorted by lowercased key, subpath segments that are
        /// empty or "." are removed.
        /// </summary>
        public static string NormalizePurl(string purl)
        {
            if (string.IsNullOrWhiteSpace(purl)) return null;

            var span = purl.AsSpan().Trim();

            // scheme, case insensitive per the purl spec
            if (!span.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase)) return null;
            span = span.Slice(4);

            // strip any leading slashes after the scheme (pkg:///type/... is valid)
            while (span.Length > 0 && span[0] == '/') span = span.Slice(1);

            // split off subpath
            ReadOnlySpan<char> subpath = default;
            var hashIndex = span.IndexOf('#');
            if (hashIndex >= 0)
            {
                subpath = span.Slice(hashIndex + 1);
                span = span.Slice(0, hashIndex);
            }

            // split off qualifiers
            ReadOnlySpan<char> qualifiers = default;
            var queryIndex = span.IndexOf('?');
            if (queryIndex >= 0)
            {
                qualifiers = span.Slice(queryIndex + 1);
                span = span.Slice(0, queryIndex);
            }

            // type
            var slashIndex = span.IndexOf('/');
            if (slashIndex <= 0) return null;
            var type = span.Slice(0, slashIndex);
            span = span.Slice(slashIndex + 1);
            for (var i = 0; i < type.Length; i++)
            {
                var c = type[i];
                var valid = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '+' || c == '-';
                if (!valid) return null;
            }

            // version is everything after the last '@'
            ReadOnlySpan<char> version = default;
            var atIndex = span.LastIndexOf('@');
            if (atIndex >= 0)
            {
                version = span.Slice(atIndex + 1);
                span = span.Slice(0, atIndex);
            }

            // name is the last path segment, namespace is everything before it
            var lastSlash = span.LastIndexOf('/');
            ReadOnlySpan<char> namespacePart = default;
            var name = span;
            if (lastSlash >= 0)
            {
                namespacePart = span.Slice(0, lastSlash);
                name = span.Slice(lastSlash + 1);
            }
            if (name.Length == 0) return null;

            var decodedName = DecodeAndLower(name);
            if (decodedName.Length == 0) return null;

            var sb = new StringBuilder(purl.Length);
            sb.Append("pkg:");
            AppendLower(sb, type);
            sb.Append('/');

            // namespace segments, empty segments are dropped so that
            // "pkg:npm//name" and "pkg:npm/name" are equivalent
            if (namespacePart.Length > 0)
            {
                var remaining = namespacePart;
                while (remaining.Length > 0)
                {
                    var segEnd = remaining.IndexOf('/');
                    ReadOnlySpan<char> segment;
                    if (segEnd < 0)
                    {
                        segment = remaining;
                        remaining = default;
                    }
                    else
                    {
                        segment = remaining.Slice(0, segEnd);
                        remaining = remaining.Slice(segEnd + 1);
                    }
                    if (segment.Length == 0) continue;
                    sb.Append(DecodeAndLower(segment));
                    sb.Append('/');
                }
            }

            sb.Append(decodedName);

            if (version.Length > 0)
            {
                var decodedVersion = PercentDecode(version);
                if (decodedVersion.Length > 0)
                {
                    sb.Append('@');
                    sb.Append(decodedVersion);
                }
            }

            AppendQualifiers(sb, qualifiers);
            AppendSubpath(sb, subpath);

            return sb.ToString();
        }

        /// <summary>
        /// Returns the canonical (lowercased, trimmed) form of a CPE, or null
        /// if the value does not look like a CPE 2.2/2.3 identifier.
        /// </summary>
        public static string NormalizeCpe(string cpe)
        {
            if (string.IsNullOrWhiteSpace(cpe)) return null;
            var trimmed = cpe.Trim();
            if (!trimmed.StartsWith("cpe:2.3:", StringComparison.OrdinalIgnoreCase)
                && !trimmed.StartsWith("cpe:/", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            return trimmed.ToLowerInvariant();
        }

        /// <summary>
        /// Normalizes all components (including nested components) of a BOM
        /// into equivalence classes and builds the
        /// original-identifier / canonical-identifier / equivalence-class
        /// mapping table. Components whose identifiers can not be normalized
        /// are preserved as-is in their own equivalence class.
        /// </summary>
        public static NormalizationResult NormalizeComponents(Bom bom)
        {
            var result = new NormalizationResult
            {
                IdentifierMappings = new List<IdentifierMapping>(),
                EquivalenceClasses = new List<EquivalenceClass>(),
            };
            if (bom?.Components == null) return result;

            var classIds = new Dictionary<string, int>(StringComparer.Ordinal);
            NormalizeComponentList(bom.Components, result, classIds);
            return result;
        }

        private static void NormalizeComponentList(
            List<Component> components,
            NormalizationResult result,
            Dictionary<string, int> classIds)
        {
            foreach (var component in components)
            {
                if (component == null) continue;
                result.IdentifierMappings.Add(NormalizeComponent(component, result, classIds));
                if (component.Components != null)
                {
                    NormalizeComponentList(component.Components, result, classIds);
                }
            }
        }

        private static IdentifierMapping NormalizeComponent(
            Component component,
            NormalizationResult result,
            Dictionary<string, int> classIds)
        {
            var mapping = new IdentifierMapping();

            var canonicalPurl = NormalizePurl(component.Purl);
            var canonicalCpe = NormalizeCpe(component.Cpe);

            if (canonicalPurl != null)
            {
                mapping.OriginalIdentifier = component.Purl;
                mapping.CanonicalIdentifier = canonicalPurl;
                mapping.Source = SourcePurl;
                if (canonicalCpe != null)
                {
                    // a component carrying both purl and CPE is keyed on the
                    // purl, the CPE is recorded as an alias of the same class
                    mapping.Aliases = new List<string> { canonicalCpe };
                }
            }
            else if (canonicalCpe != null)
            {
                mapping.OriginalIdentifier = string.IsNullOrEmpty(component.Cpe)
                    ? component.Purl
                    : component.Cpe;
                mapping.CanonicalIdentifier = canonicalCpe;
                mapping.Source = SourceCpe;
            }
            else if (!string.IsNullOrWhiteSpace(component.Name))
            {
                var sb = new StringBuilder();
                if (!string.IsNullOrWhiteSpace(component.Group))
                {
                    sb.Append(component.Group.Trim().ToLowerInvariant());
                }
                sb.Append('/');
                sb.Append(component.Name.Trim().ToLowerInvariant());
                if (!string.IsNullOrWhiteSpace(component.Version))
                {
                    sb.Append('@');
                    sb.Append(component.Version.Trim());
                }
                mapping.OriginalIdentifier = string.IsNullOrEmpty(component.Purl)
                    ? sb.ToString()
                    : component.Purl;
                mapping.CanonicalIdentifier = sb.ToString();
                mapping.Source = SourceNameVersion;
            }
            else
            {
                // normalization failed, preserve the original identifier as-is
                var original = component.Purl;
                if (string.IsNullOrEmpty(original)) original = component.Cpe;
                if (string.IsNullOrEmpty(original)) original = component.BomRef;
                if (string.IsNullOrEmpty(original)) original = "(unidentified component)";
                mapping.OriginalIdentifier = original;
                mapping.CanonicalIdentifier = original;
                mapping.Source = SourcePreserved;
                mapping.Preserved = true;
            }

            var classKey = mapping.Preserved
                ? " preserved:" + mapping.OriginalIdentifier
                : mapping.CanonicalIdentifier;

            if (!classIds.TryGetValue(classKey, out var classIndex))
            {
                classIndex = result.EquivalenceClasses.Count;
                classIds.Add(classKey, classIndex);
                result.EquivalenceClasses.Add(new EquivalenceClass
                {
                    Id = "EQ-" + (classIndex + 1).ToString("D6", System.Globalization.CultureInfo.InvariantCulture),
                    CanonicalIdentifier = mapping.CanonicalIdentifier,
                    Preserved = mapping.Preserved,
                    Members = new List<string>(),
                });
            }

            var equivalenceClass = result.EquivalenceClasses[classIndex];
            mapping.EquivalenceClass = equivalenceClass.Id;
            equivalenceClass.Members.Add(mapping.OriginalIdentifier);

            return mapping;
        }

        private static void AppendQualifiers(StringBuilder sb, ReadOnlySpan<char> qualifiers)
        {
            if (qualifiers.Length == 0) return;

            List<KeyValuePair<string, string>> pairs = null;
            var remaining = qualifiers;
            while (remaining.Length > 0)
            {
                var ampIndex = remaining.IndexOf('&');
                ReadOnlySpan<char> pair;
                if (ampIndex < 0)
                {
                    pair = remaining;
                    remaining = default;
                }
                else
                {
                    pair = remaining.Slice(0, ampIndex);
                    remaining = remaining.Slice(ampIndex + 1);
                }

                var eqIndex = pair.IndexOf('=');
                if (eqIndex <= 0) continue;
                var key = DecodeAndLower(pair.Slice(0, eqIndex));
                var value = PercentDecode(pair.Slice(eqIndex + 1));
                // qualifiers with empty values are not part of the canonical form
                if (key.Length == 0 || value.Length == 0) continue;
                pairs ??= new List<KeyValuePair<string, string>>();
                pairs.Add(new KeyValuePair<string, string>(key, value));
            }

            if (pairs == null || pairs.Count == 0) return;
            pairs.Sort(static (a, b) => string.CompareOrdinal(a.Key, b.Key));

            var first = true;
            foreach (var pair in pairs)
            {
                sb.Append(first ? '?' : '&');
                first = false;
                sb.Append(pair.Key);
                sb.Append('=');
                sb.Append(pair.Value);
            }
        }

        private static void AppendSubpath(StringBuilder sb, ReadOnlySpan<char> subpath)
        {
            if (subpath.Length == 0) return;

            var appended = false;
            var remaining = subpath;
            while (remaining.Length > 0)
            {
                var segEnd = remaining.IndexOf('/');
                ReadOnlySpan<char> segment;
                if (segEnd < 0)
                {
                    segment = remaining;
                    remaining = default;
                }
                else
                {
                    segment = remaining.Slice(0, segEnd);
                    remaining = remaining.Slice(segEnd + 1);
                }
                if (segment.Length == 0 || (segment.Length == 1 && segment[0] == '.')) continue;
                sb.Append(appended ? '/' : '#');
                appended = true;
                sb.Append(PercentDecode(segment));
            }
        }

        private static void AppendLower(StringBuilder sb, ReadOnlySpan<char> value)
        {
            foreach (var c in value)
            {
                sb.Append(char.ToLowerInvariant(c));
            }
        }

        private static string DecodeAndLower(ReadOnlySpan<char> value)
        {
            var decoded = PercentDecode(value);
            return decoded.Length == 0 ? decoded : decoded.ToLowerInvariant();
        }

        private static string PercentDecode(ReadOnlySpan<char> value)
        {
            if (value.Length == 0) return string.Empty;
            if (value.IndexOf('%') < 0) return value.ToString();

            StringBuilder sb = null;
            for (var i = 0; i < value.Length; i++)
            {
                var c = value[i];
                if (c == '%' && i + 2 < value.Length
                    && IsHex(value[i + 1]) && IsHex(value[i + 2]))
                {
                    sb ??= new StringBuilder(value.Length).Append(value.Slice(0, i).ToString());
                    sb.Append((char)((HexValue(value[i + 1]) << 4) | HexValue(value[i + 2])));
                    i += 2;
                }
                else if (sb != null)
                {
                    sb.Append(c);
                }
            }

            return sb == null ? value.ToString() : sb.ToString();
        }

        private static bool IsHex(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return c - 'A' + 10;
        }
    }
}

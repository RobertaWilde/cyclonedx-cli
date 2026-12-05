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
using System.Linq;
using System.Text;
using CycloneDX.Models;

namespace CycloneDX.Cli.Semantic
{
    internal enum IdentityStrength
    {
        Strong,
        Package,
        Coarse,
        Dependency
    }

    internal struct IdentityKey
    {
        public string Key { get; set; }
        public IdentityStrength Strength { get; set; }
        public string Evidence { get; set; }
    }

    /// <summary>
    /// Normalized identifier facts for a component. Keys are versionless where
    /// possible so a version bump does not turn into a delete plus an add.
    /// </summary>
    internal sealed class ComponentFacts
    {
        public Component Component { get; set; }
        public string Type { get; set; }
        public string Group { get; set; }
        public string Name { get; set; }
        public string Version { get; set; }
        public string BomRef { get; set; }
        public string Purl { get; set; }
        public string Cpe { get; set; }
        public string PurlFull { get; set; }
        public string PurlBase { get; set; }
        public string PurlName { get; set; }
        public string PurlShortName { get; set; }
        public string PurlNamespace { get; set; }
        public string CpeFull { get; set; }
        public string CpeBase { get; set; }
        public string CpeName { get; set; }
        public string CpeVendor { get; set; }
        public string CpeProduct { get; set; }
        public string SwidTagId { get; set; }
        public string ExactSignature { get; set; }
        public string Display => _display ??= BuildDisplay(Component);
        public List<IdentityKey> Keys { get; } = new List<IdentityKey>(6);
        public List<string> OutDependencyTokens { get; } = new List<string>();
        public List<string> InDependencyTokens { get; } = new List<string>();
        private string _display;
        private string _neighborToken;

        public static ComponentFacts Create(Component component)
        {
            var facts = new ComponentFacts
            {
                Component = component,
                Type = Normalize(component.Type.ToString()),
                Group = Normalize(component.Group),
                Name = Normalize(component.Name),
                Version = Normalize(component.Version),
                BomRef = Normalize(component.BomRef)
            };

            if (component.Purl != null)
            {
                facts.Purl = component.Purl.Trim();
                var purl = PurlParser.Parse(component.Purl);
                if (purl != null)
                {
                    facts.PurlFull = purl.Full;
                    facts.PurlBase = purl.Base;
                    facts.PurlName = purl.NameKey;
                    facts.PurlShortName = purl.Name;
                    facts.PurlNamespace = purl.Namespace;

                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "purl-base:" + purl.Base,
                        Strength = IdentityStrength.Package,
                        Evidence = "purl"
                    });
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "purl-name:" + purl.NameKey,
                        Strength = IdentityStrength.Coarse,
                        Evidence = "purl"
                    });
                }
            }

            if (component.Cpe != null)
            {
                facts.Cpe = component.Cpe.Trim();
                var cpe = CpeParser.Parse(component.Cpe);
                if (cpe != null)
                {
                    facts.CpeFull = cpe.Full;
                    facts.CpeBase = cpe.Base;
                    facts.CpeName = cpe.NameKey;
                    facts.CpeVendor = cpe.Vendor;
                    facts.CpeProduct = cpe.Product;

                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "cpe-base:" + cpe.Base,
                        Strength = IdentityStrength.Package,
                        Evidence = "cpe"
                    });
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "cpe-name:" + cpe.NameKey,
                        Strength = IdentityStrength.Coarse,
                        Evidence = "cpe"
                    });
                }
            }

            if (component.Swid?.TagId != null)
            {
                facts.SwidTagId = Normalize(component.Swid.TagId);
                facts.Keys.Add(new IdentityKey
                {
                    Key = "swid:" + facts.SwidTagId,
                    Strength = IdentityStrength.Strong,
                    Evidence = "swid"
                });
            }
            else if (component.Swid?.Name != null)
            {
                facts.Keys.Add(new IdentityKey
                {
                    Key = "swid-name:" + Normalize(component.Swid.Name),
                    Strength = IdentityStrength.Coarse,
                    Evidence = "swid"
                });
            }

            if (component.OmniborId != null)
            {
                foreach (var id in component.OmniborId)
                {
                    if (string.IsNullOrWhiteSpace(id)) continue;
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "content:omnibor:" + Normalize(id),
                        Strength = IdentityStrength.Strong,
                        Evidence = "content-id"
                    });
                }
            }

            if (component.Swhid != null)
            {
                foreach (var id in component.Swhid)
                {
                    if (string.IsNullOrWhiteSpace(id)) continue;
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "content:swhid:" + Normalize(id),
                        Strength = IdentityStrength.Strong,
                        Evidence = "content-id"
                    });
                }
            }

            if (component.Hashes != null)
            {
                foreach (var hash in component.Hashes)
                {
                    if (hash == null || string.IsNullOrWhiteSpace(hash.Content)) continue;
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "hash:" + hash.Alg.ToString().ToLowerInvariant() + ":" + Normalize(hash.Content),
                        Strength = IdentityStrength.Strong,
                        Evidence = "hash"
                    });
                }
            }

            if (facts.BomRef != null)
            {
                facts.Keys.Add(new IdentityKey
                {
                    Key = "ref:" + facts.BomRef,
                    Strength = IdentityStrength.Package,
                    Evidence = "bom-ref"
                });
            }

            if (facts.Type != null && facts.Name != null)
            {
                if (facts.PurlBase == null && facts.CpeBase == null)
                {
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "pkgname:" + facts.Type + ":" + (facts.Group ?? string.Empty) + ":" + facts.Name,
                        Strength = IdentityStrength.Package,
                        Evidence = "name"
                    });
                }
                if (facts.PurlShortName == null || facts.Name != facts.PurlShortName)
                {
                    facts.Keys.Add(new IdentityKey
                    {
                        Key = "name:" + facts.Type + ":" + facts.Name,
                        Strength = IdentityStrength.Coarse,
                        Evidence = "name"
                    });
                }
            }

            facts.ExactSignature = BuildExactSignature(facts);
            return facts;
        }

        private static string BuildExactSignature(ComponentFacts facts)
        {
            if (facts.PurlFull != null) return "purl|" + facts.Type + "|" + facts.PurlFull;
            if (facts.CpeFull != null) return "cpe|" + facts.Type + "|" + facts.CpeFull;
            if (facts.SwidTagId != null) return "swid|" + facts.Type + "|" + facts.SwidTagId + "|" + facts.Version;

            var hashKeys = facts.Keys
                .Where(k => k.Key.StartsWith("hash:", StringComparison.Ordinal))
                .Select(k => k.Key)
                .OrderBy(k => k, StringComparer.Ordinal)
                .ToList();
            if (hashKeys.Count > 0)
            {
                return "hash|" + facts.Type + "|" + facts.Group + "|" + facts.Name + "|" + facts.Version
                    + "|" + string.Join(",", hashKeys);
            }

            return "name|" + facts.Type + "|" + facts.Group + "|" + facts.Name + "|" + facts.Version;
        }

        public string GetNeighborToken()
        {
            if (_neighborToken != null) return _neighborToken;
            if (PurlName != null) _neighborToken = "p:" + PurlName;
            else if (CpeName != null) _neighborToken = "c:" + CpeName;
            else if (SwidTagId != null) _neighborToken = "s:" + SwidTagId;
            else if (Type != null && Name != null) _neighborToken = "n:" + Type + ":" + Name;
            else if (BomRef != null) _neighborToken = "r:" + BomRef;
            else _neighborToken = "x:" + Display;
            return _neighborToken;
        }

        private static string BuildDisplay(Component component)
        {
            if (!string.IsNullOrWhiteSpace(component.Purl)) return component.Purl.Trim();
            var group = string.IsNullOrWhiteSpace(component.Group) ? string.Empty : component.Group.Trim() + " ";
            var name = string.IsNullOrWhiteSpace(component.Name) ? string.Empty : component.Name.Trim();
            var version = string.IsNullOrWhiteSpace(component.Version) ? string.Empty : " @ " + component.Version.Trim();
            var display = group + name + version;
            if (display.Length == 0 && !string.IsNullOrWhiteSpace(component.BomRef)) return component.BomRef.Trim();
            return display;
        }

        internal static string Normalize(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var trimmed = value.Trim();
            for (var i = 0; i < trimmed.Length; i++)
            {
                if (char.IsUpper(trimmed[i])) return trimmed.ToLowerInvariant();
            }
            return trimmed;
        }
    }

    internal sealed class PurlParts
    {
        public string Type { get; set; }
        public string Namespace { get; set; }
        public string Name { get; set; }
        public string Version { get; set; }
        public string Full { get; set; }
        public string Base { get; set; }
        public string NameKey { get; set; }
    }

    internal static class PurlParser
    {
        public static PurlParts Parse(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var purl = value.Trim();
            if (!purl.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase)) return null;

            var body = purl.Substring(4);
            var subpath = string.Empty;
            var qualifiers = string.Empty;

            var hashIndex = body.IndexOf('#', StringComparison.Ordinal);
            if (hashIndex >= 0)
            {
                subpath = body.Substring(hashIndex + 1);
                body = body.Substring(0, hashIndex);
            }

            var questionIndex = body.IndexOf('?', StringComparison.Ordinal);
            if (questionIndex >= 0)
            {
                qualifiers = body.Substring(questionIndex + 1);
                body = body.Substring(0, questionIndex);
            }

            var atIndex = body.LastIndexOf('@');
            var version = string.Empty;
            if (atIndex >= 0)
            {
                version = body.Substring(atIndex + 1);
                body = body.Substring(0, atIndex);
            }

            var segments = body.Split('/');
            if (segments.Length < 2) return null;

            var type = NormalizeSegment(segments[0]);
            var name = NormalizeSegment(segments[segments.Length - 1]);
            if (type == null || name == null) return null;

            var namespaceName = string.Empty;
            if (segments.Length == 3)
            {
                namespaceName = NormalizeSegment(segments[1]);
            }
            else if (segments.Length > 3)
            {
                var namespaceSegments = new string[segments.Length - 2];
                for (var i = 1; i < segments.Length - 1; i++)
                {
                    namespaceSegments[i - 1] = NormalizeSegment(segments[i]);
                }
                namespaceName = string.Join("/", namespaceSegments);
            }

            var sortedQualifiers = NormalizeQualifiers(qualifiers);
            var normalizedSubpath = NormalizeSegment(subpath);
            var versionString = ComponentFacts.Normalize(PercentDecode(version)) ?? string.Empty;

            var result = new PurlParts
            {
                Type = type,
                Namespace = namespaceName,
                Name = name,
                Version = versionString,
                NameKey = type + "/" + name
            };

            var namespacePath = string.IsNullOrEmpty(namespaceName) ? string.Empty : namespaceName + "/";
            var path = type + "/" + namespacePath + name;
            var full = path;
            if (versionString.Length > 0) full += "@" + versionString;
            if (sortedQualifiers.Length > 0) full += "?" + sortedQualifiers;
            if (normalizedSubpath != null) full += "#" + normalizedSubpath;

            result.Full = full;
            result.Base = path;
            return result;
        }

        private static string NormalizeSegment(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            return ComponentFacts.Normalize(PercentDecode(value));
        }

        private static string PercentDecode(string value)
        {
            if (string.IsNullOrEmpty(value) || value.IndexOf('%', StringComparison.Ordinal) < 0) return value;
            try
            {
                return Uri.UnescapeDataString(value);
            }
            catch (UriFormatException)
            {
                return value;
            }
        }

        private static string NormalizeQualifiers(string qualifiers)
        {
            if (string.IsNullOrWhiteSpace(qualifiers)) return string.Empty;
            return string.Join('&', qualifiers
                .Split('&')
                .Where(q => !string.IsNullOrWhiteSpace(q))
                .Select(q => ComponentFacts.Normalize(q))
                .OrderBy(q => q, StringComparer.Ordinal));
        }
    }

    internal sealed class CpeParts
    {
        public string Vendor { get; set; }
        public string Product { get; set; }
        public string Full { get; set; }
        public string Base { get; set; }
        public string NameKey { get; set; }
    }

    internal static class CpeParser
    {
        public static CpeParts Parse(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var cpe = value.Trim().ToLowerInvariant();

            string body;
            if (cpe.StartsWith("cpe:2.3:", StringComparison.Ordinal))
            {
                body = cpe.Substring("cpe:2.3:".Length);
            }
            else if (cpe.StartsWith("cpe:/", StringComparison.Ordinal))
            {
                body = cpe.Substring("cpe:/".Length);
            }
            else
            {
                return new CpeParts
                {
                    Vendor = string.Empty,
                    Product = string.Empty,
                    Full = cpe,
                    Base = cpe,
                    NameKey = cpe
                };
            }

            var fields = SplitEscaped(body, ':');
            if (fields.Count < 3) return null;

            var part = fields[0];
            var vendor = fields[1];
            var product = fields[2];

            return new CpeParts
            {
                Vendor = vendor,
                Product = product,
                Full = cpe,
                Base = part + ":" + vendor + ":" + product,
                NameKey = part + ":" + product
            };
        }

        private static List<string> SplitEscaped(string value, char separator)
        {
            var result = new List<string>();
            var current = new StringBuilder();
            for (var i = 0; i < value.Length; i++)
            {
                var c = value[i];
                if (c == '\\' && i + 1 < value.Length)
                {
                    current.Append(c);
                    current.Append(value[i + 1]);
                    i++;
                }
                else if (c == separator)
                {
                    result.Add(current.ToString());
                    current.Clear();
                }
                else
                {
                    current.Append(c);
                }
            }
            result.Add(current.ToString());
            return result;
        }
    }
}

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
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using CycloneDX.Models;
using Xunit;

namespace CycloneDX.Cli.Tests
{
    public class NormalizeTests
    {
        private const string LodashCpe = "cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*";

        private static Bom BomWithPurls(params string[] purls)
        {
            return new Bom
            {
                Components = purls.Select(purl => new Component { Purl = purl }).ToList(),
            };
        }

        [Fact]
        public void PurlWithQualifiers_CanonicalizesAndSortsQualifiers()
        {
            var canonical = ComponentIdentityNormalizer.NormalizePurl(
                "pkg:maven/org/foo@1.0?scope=runtime&classifier=sources");
            Assert.Equal("pkg:maven/org/foo@1.0?classifier=sources&scope=runtime", canonical);
        }

        [Fact]
        public void PurlWithQualifiers_DifferentOrderAndCase_AreEquivalent()
        {
            var bom = BomWithPurls(
                "pkg:maven/Org/Foo@1.0?Scope=runtime&classifier=sources",
                "pkg:maven/org/foo@1.0?classifier=sources&scope=runtime");

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            Assert.Single(result.EquivalenceClasses);
            Assert.Equal(
                result.IdentifierMappings[0].EquivalenceClass,
                result.IdentifierMappings[1].EquivalenceClass);
            Assert.Equal(
                "pkg:maven/org/foo@1.0?classifier=sources&scope=runtime",
                result.IdentifierMappings[0].CanonicalIdentifier);
        }

        [Fact]
        public void PurlWithEmptyQualifierValue_QualifierIsDropped()
        {
            var canonical = ComponentIdentityNormalizer.NormalizePurl(
                "pkg:maven/org/foo@1.0?classifier=&scope=runtime");
            Assert.Equal("pkg:maven/org/foo@1.0?scope=runtime", canonical);
        }

        [Fact]
        public void CaseDifferences_AreEquivalent()
        {
            var bom = BomWithPurls(
                "PKG:MAVEN/ORG/FOO@1.0",
                "pkg:maven/org/foo@1.0");

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            Assert.Single(result.EquivalenceClasses);
            Assert.Equal("pkg:maven/org/foo@1.0", result.IdentifierMappings[0].CanonicalIdentifier);
            Assert.Equal("pkg:maven/org/foo@1.0", result.IdentifierMappings[1].CanonicalIdentifier);
        }

        [Fact]
        public void EmptyNamespace_IsEquivalentToNoNamespace()
        {
            var bom = BomWithPurls(
                "pkg:npm//lodash@4.17.21",
                "pkg:npm/lodash@4.17.21");

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            Assert.Single(result.EquivalenceClasses);
            Assert.Equal("pkg:npm/lodash@4.17.21", result.IdentifierMappings[0].CanonicalIdentifier);
            Assert.Equal("pkg:npm/lodash@4.17.21", result.IdentifierMappings[1].CanonicalIdentifier);
        }

        [Fact]
        public void ComponentWithPurlAndCpe_PurlIsCanonicalAndCpeIsAlias()
        {
            var bom = new Bom
            {
                Components = new List<Component>
                {
                    new Component
                    {
                        Purl = "pkg:npm/lodash@4.17.21",
                        Cpe = LodashCpe,
                    },
                },
            };

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            var mapping = Assert.Single(result.IdentifierMappings);
            Assert.Equal("pkg:npm/lodash@4.17.21", mapping.CanonicalIdentifier);
            Assert.Equal(ComponentIdentityNormalizer.SourcePurl, mapping.Source);
            var alias = Assert.Single(mapping.Aliases);
            Assert.Equal(LodashCpe, alias);
        }

        [Fact]
        public void CpeOnlyComponent_CpeIsCanonical()
        {
            var bom = new Bom
            {
                Components = new List<Component>
                {
                    new Component { Cpe = "CPE:2.3:a:Lodash:Lodash:4.17.21:*:*:*:*:*:*:*" },
                },
            };

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            var mapping = Assert.Single(result.IdentifierMappings);
            Assert.Equal(LodashCpe, mapping.CanonicalIdentifier);
            Assert.Equal(ComponentIdentityNormalizer.SourceCpe, mapping.Source);
        }

        [Fact]
        public void InvalidPurlWithoutOtherIdentifiers_IsPreserved()
        {
            var bom = BomWithPurls("not-a-purl");

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            var mapping = Assert.Single(result.IdentifierMappings);
            Assert.True(mapping.Preserved);
            Assert.Equal(ComponentIdentityNormalizer.SourcePreserved, mapping.Source);
            Assert.Equal("not-a-purl", mapping.OriginalIdentifier);
            Assert.Equal("not-a-purl", mapping.CanonicalIdentifier);
            var equivalenceClass = Assert.Single(result.EquivalenceClasses);
            Assert.True(equivalenceClass.Preserved);
        }

        [Fact]
        public void InvalidPurlWithCpe_FallsBackToCpe()
        {
            var bom = new Bom
            {
                Components = new List<Component>
                {
                    new Component
                    {
                        Purl = "not-a-purl",
                        Cpe = LodashCpe,
                    },
                },
            };

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            var mapping = Assert.Single(result.IdentifierMappings);
            Assert.False(mapping.Preserved);
            Assert.Equal(ComponentIdentityNormalizer.SourceCpe, mapping.Source);
            Assert.Equal(LodashCpe, mapping.CanonicalIdentifier);
        }

        [Fact]
        public void NoPurlOrCpe_FallsBackToGroupNameVersion()
        {
            var bom = new Bom
            {
                Components = new List<Component>
                {
                    new Component { Group = "Org", Name = "Foo", Version = "1.0" },
                },
            };

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            var mapping = Assert.Single(result.IdentifierMappings);
            Assert.Equal(ComponentIdentityNormalizer.SourceNameVersion, mapping.Source);
            Assert.Equal("org/foo@1.0", mapping.CanonicalIdentifier);
        }

        [Fact]
        public void NestedComponents_AreNormalized()
        {
            var bom = new Bom
            {
                Components = new List<Component>
                {
                    new Component
                    {
                        Purl = "pkg:maven/org/foo@1.0",
                        Components = new List<Component>
                        {
                            new Component { Purl = "PKG:MAVEN/ORG/FOO@1.0" },
                        },
                    },
                },
            };

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            Assert.Equal(2, result.IdentifierMappings.Count);
            Assert.Single(result.EquivalenceClasses);
        }

        [Fact]
        public void MappingTable_ContainsOriginalCanonicalAndEquivalenceClass()
        {
            var bom = BomWithPurls("pkg:maven/Org/Foo@1.0", "pkg:maven/org/foo@1.0");

            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);

            Assert.Equal(2, result.IdentifierMappings.Count);
            Assert.All(result.IdentifierMappings, mapping =>
            {
                Assert.False(string.IsNullOrEmpty(mapping.OriginalIdentifier));
                Assert.False(string.IsNullOrEmpty(mapping.CanonicalIdentifier));
                Assert.False(string.IsNullOrEmpty(mapping.EquivalenceClass));
            });
            Assert.Equal("pkg:maven/Org/Foo@1.0", result.IdentifierMappings[0].OriginalIdentifier);
            Assert.Equal("pkg:maven/org/foo@1.0", result.IdentifierMappings[0].CanonicalIdentifier);
        }

        [Fact]
        public void Performance_500000Components_NormalizesUnder2Seconds()
        {
            var bom = new Bom
            {
                Components = new List<Component>(500_000),
            };
            for (var i = 0; i < 500_000; i++)
            {
                bom.Components.Add(new Component
                {
                    Purl = $"pkg:maven/Org{i % 1000}/Foo{i % 5000}@1.0.{i % 100}?Scope=runtime&classifier=sources",
                    Cpe = $"cpe:2.3:a:org{i % 1000}:foo{i % 5000}:1.0.{i % 100}:*:*:*:*:*:*:*",
                });
            }

            var stopwatch = Stopwatch.StartNew();
            var result = ComponentIdentityNormalizer.NormalizeComponents(bom);
            stopwatch.Stop();

            Assert.Equal(500_000, result.IdentifierMappings.Count);
            Assert.True(
                stopwatch.ElapsedMilliseconds < 2000,
                $"Normalization of 500,000 components took {stopwatch.ElapsedMilliseconds} ms, expected under 2000 ms");
        }

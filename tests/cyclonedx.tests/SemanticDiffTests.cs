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
using CycloneDX.Cli.Semantic;
using CycloneDX.Models;
using Xunit;

namespace CycloneDX.Cli.Tests
{
    public class SemanticDiffTests
    {
        [Fact]
        public void VersionOnlyChangeIsNotDeletePlusAdd()
        {
            var from = BomWith(BuildComponent("acme", "lib", "1.0.0", "pkg:npm/acme/lib@1.0.0", "from"));
            var to = BomWith(BuildComponent("acme", "lib", "2.0.0", "pkg:npm/acme/lib@2.0.0", "to"));

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses);
            Assert.Equal("version-changed", row.DiffType);
            Assert.False(row.Noise);
            Assert.Single(row.ComponentsFrom);
            Assert.Single(row.ComponentsTo);
            Assert.Equal(1, result.Summary.VersionChanged);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void NamespaceOnlyChangeIsReportedAsNamespaceChange()
        {
            var from = BomWith(BuildComponent("old.group", "lib", "1.0.0", "pkg:maven/old.group/lib@1.0.0", "from"));
            var to = BomWith(BuildComponent("new.group", "lib", "1.0.0", "pkg:maven/new.group/lib@1.0.0", "to"));

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses);
            Assert.Equal("namespace-changed", row.DiffType);
            Assert.False(row.Noise);
            Assert.Contains("purl", row.MatchedBy);
            Assert.Equal(1, result.Summary.NamespaceChanged);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void RenameWithStableContentIdentityIsReportedAsRename()
        {
            var from = BomWith(ComponentWithHash("old-name", "1.0.0", "abc", "from"));
            var to = BomWith(ComponentWithHash("new-name", "1.0.0", "abc", "to"));

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses);
            Assert.Equal("renamed", row.DiffType);
            Assert.False(row.Noise);
            Assert.Contains("hash", row.MatchedBy);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void ManyToManyEquivalenceClassIsCollapsedBeforeComparison()
        {
            var from = BomWith(
                BuildComponent("scope-a", "tool", "1.0.0", "pkg:npm/scope-a/tool@1.0.0", "from-a"),
                BuildComponent("scope-b", "tool", "1.0.0", "pkg:npm/scope-b/tool@1.0.0", "from-b"));
            var to = BomWith(
                BuildComponent("scope-c", "tool", "2.0.0", "pkg:npm/scope-c/tool@2.0.0", "to-c"),
                BuildComponent("scope-d", "tool", "2.0.0", "pkg:npm/scope-d/tool@2.0.0", "to-d"));

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses);
            Assert.Equal("many-to-many", row.DiffType);
            Assert.Equal(2, row.ComponentsFrom.Count);
            Assert.Equal(2, row.ComponentsTo.Count);
            Assert.False(row.Noise);
            Assert.Equal(1, result.Summary.ManyToMany);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void SplitComponentIsOneToManyNotDeletePlusAdd()
        {
            var from = BomWith(
                BuildComponent("acme", "foo", "1.0.0", "pkg:npm/acme/foo@1.0.0", "foo"),
                BuildComponent("acme", "dep1", "1.0.0", "pkg:npm/acme/dep1@1.0.0", "dep1"),
                BuildComponent("acme", "dep2", "1.0.0", "pkg:npm/acme/dep2@1.0.0", "dep2"));
            var to = BomWith(
                BuildComponent("acme", "foo-core", "1.0.0", "pkg:npm/acme/foo-core@1.0.0", "foo-core"),
                BuildComponent("acme", "foo-ui", "1.0.0", "pkg:npm/acme/foo-ui@1.0.0", "foo-ui"),
                BuildComponent("acme", "dep1", "1.0.0", "pkg:npm/acme/dep1@1.0.0", "dep1"),
                BuildComponent("acme", "dep2", "1.0.0", "pkg:npm/acme/dep2@1.0.0", "dep2"));
            from.Dependencies = new List<Dependency>
            {
                new Dependency
                {
                    Ref = "foo",
                    Dependencies = new List<Dependency>
                    {
                        new Dependency { Ref = "dep1" },
                        new Dependency { Ref = "dep2" }
                    }
                }
            };
            to.Dependencies = new List<Dependency>
            {
                new Dependency
                {
                    Ref = "foo-core",
                    Dependencies = new List<Dependency> { new Dependency { Ref = "dep1" } }
                },
                new Dependency
                {
                    Ref = "foo-ui",
                    Dependencies = new List<Dependency> { new Dependency { Ref = "dep2" } }
                }
            };

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses, r => r.DiffType == "split");
            Assert.Equal("split", row.DiffType);
            Assert.Single(row.ComponentsFrom);
            Assert.Equal(2, row.ComponentsTo.Count);
            Assert.Contains("name-prefix", row.MatchedBy);
            Assert.Contains("dependency", row.MatchedBy);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void SplitWithRetainedIdentityIsStillOneToMany()
        {
            var from = BomWith(
                BuildComponent("acme", "foo", "1.0.0", "pkg:npm/acme/foo@1.0.0", "foo"),
                BuildComponent("acme", "dep1", "1.0.0", "pkg:npm/acme/dep1@1.0.0", "dep1"),
                BuildComponent("acme", "dep2", "1.0.0", "pkg:npm/acme/dep2@1.0.0", "dep2"));
            var to = BomWith(
                BuildComponent("acme", "foo", "1.0.0", "pkg:npm/acme/foo@1.0.0", "foo"),
                BuildComponent("acme", "foo-ui", "1.0.0", "pkg:npm/acme/foo-ui@1.0.0", "foo-ui"),
                BuildComponent("acme", "dep1", "1.0.0", "pkg:npm/acme/dep1@1.0.0", "dep1"),
                BuildComponent("acme", "dep2", "1.0.0", "pkg:npm/acme/dep2@1.0.0", "dep2"));
            from.Dependencies = new List<Dependency>
            {
                new Dependency
                {
                    Ref = "foo",
                    Dependencies = new List<Dependency>
                    {
                        new Dependency { Ref = "dep1" },
                        new Dependency { Ref = "dep2" }
                    }
                }
            };
            to.Dependencies = new List<Dependency>
            {
                new Dependency
                {
                    Ref = "foo",
                    Dependencies = new List<Dependency> { new Dependency { Ref = "dep1" } }
                },
                new Dependency
                {
                    Ref = "foo-ui",
                    Dependencies = new List<Dependency> { new Dependency { Ref = "dep2" } }
                }
            };

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses, r => r.DiffType == "split");
            Assert.Single(row.ComponentsFrom);
            Assert.Equal(2, row.ComponentsTo.Count);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void DependencyRelationshipMatchesRenamedComponent()
        {
            var from = BomWith(
                BuildComponent(null, "old-name", "1.0.0", null, "old"),
                BuildComponent("acme", "dep", "1.0.0", "pkg:npm/acme/dep@1.0.0", "dep"));
            var to = BomWith(
                BuildComponent(null, "new-name", "1.0.0", null, "new"),
                BuildComponent("acme", "dep", "1.0.0", "pkg:npm/acme/dep@1.0.0", "dep"));
            from.Dependencies = new List<Dependency>
            {
                new Dependency
                {
                    Ref = "old",
                    Dependencies = new List<Dependency> { new Dependency { Ref = "dep" } }
                }
            };
            to.Dependencies = new List<Dependency>
            {
                new Dependency
                {
                    Ref = "new",
                    Dependencies = new List<Dependency> { new Dependency { Ref = "dep" } }
                }
            };

            var result = SemanticDiffEngine.Compare(from, to, false);

            var row = Assert.Single(result.ComponentEquivalenceClasses, r => r.DiffType == "renamed");
            Assert.Equal("renamed", row.DiffType);
            Assert.Contains("dependency", row.MatchedBy);
            Assert.Equal(0, result.Summary.Added);
            Assert.Equal(0, result.Summary.Removed);
        }

        [Fact]
        public void DuplicateComponentsAreMergedBeforeComparisonAndFilteredAsNoise()
        {
            var from = BomWith(
                BuildComponent("acme", "lib", "1.0.0", "pkg:npm/acme/lib@1.0.0", "a"),
                BuildComponent("acme", "lib", "1.0.0", "pkg:npm/acme/lib@1.0.0", "b"));
            var to = BomWith(BuildComponent("acme", "lib", "1.0.0", "pkg:npm/acme/lib@1.0.0", "c"));

            var result = SemanticDiffEngine.Compare(from, to, true);

            Assert.Equal(1, result.Summary.DuplicatesMerged);
            Assert.Equal(1, result.Summary.Unchanged);
            Assert.Equal(1, result.Summary.NoiseFiltered);
            Assert.Empty(result.ComponentEquivalenceClasses);
        }

        private static Bom BomWith(params Component[] components)
        {
            return new Bom
            {
                SpecVersion = SpecificationVersion.v1_6,
                Version = 1,
                Components = new List<Component>(components)
            };
        }

        private static Component BuildComponent(string group, string name, string version, string purl, string bomRef)
        {
            return new Component
            {
                Type = Component.Classification.Library,
                Group = group,
                Name = name,
                Version = version,
                Purl = purl,
                BomRef = bomRef
            };
        }

        private static Component ComponentWithHash(string name, string version, string hash, string bomRef)
        {
            return new Component
            {
                Type = Component.Classification.Library,
                Name = name,
                Version = version,
                BomRef = bomRef,
                Hashes = new List<Hash>
                {
                    new Hash { Alg = Hash.HashAlgorithm.SHA_256, Content = hash }
                }
            };
        }
    }
}

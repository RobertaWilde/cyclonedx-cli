// This file is part of CycloneDX CLI Tool
//
// Licensed under the Apache License, Version 2.0 (the “License”);
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an “AS IS” BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OWASP Foundation. All Rights Reserved.

using System.Collections.Generic;

namespace CycloneDX.Cli.Semantic
{
    internal enum SemanticDiffType
    {
        Unchanged,
        Added,
        Removed,
        Modified,
        VersionChanged,
        NamespaceChanged,
        Renamed,
        Split,
        Merged,
        ManyToMany
    }

    internal static class SemanticDiffTypeExtensions
    {
        public static string ToWireName(this SemanticDiffType diffType)
        {
            return diffType switch
            {
                SemanticDiffType.Unchanged => "unchanged",
                SemanticDiffType.Added => "added",
                SemanticDiffType.Removed => "removed",
                SemanticDiffType.Modified => "modified",
                SemanticDiffType.VersionChanged => "version-changed",
                SemanticDiffType.NamespaceChanged => "namespace-changed",
                SemanticDiffType.Renamed => "renamed",
                SemanticDiffType.Split => "split",
                SemanticDiffType.Merged => "merged",
                SemanticDiffType.ManyToMany => "many-to-many",
                _ => "unknown"
            };
        }
    }

    /// <summary>
    /// A compact, serializable view of a component. Deliberately does not
    /// contain the full CycloneDX component so a 200k component diff stays
    /// small and fast to serialize.
    /// </summary>
    internal sealed class SemanticComponentRef
    {
        public string Type { get; set; }
        public string Group { get; set; }
        public string Name { get; set; }
        public string Version { get; set; }
        public string Purl { get; set; }
        public string Cpe { get; set; }
        public string BomRef { get; set; }
        public string Display { get; set; }
        public int DuplicateCount { get; set; } = 1;
    }

    /// <summary>
    /// One row of the required component / equivalence class / diff type
    /// table. A row may contain several components on either side, which is
    /// how splits, merges and many-to-many matches are represented.
    /// </summary>
    internal sealed class SemanticDiffRow
    {
        public string EquivalenceClass { get; set; }
        public string DiffType { get; set; }
        public bool Noise { get; set; }
        public List<SemanticComponentRef> ComponentsFrom { get; set; } = new List<SemanticComponentRef>();
        public List<SemanticComponentRef> ComponentsTo { get; set; } = new List<SemanticComponentRef>();
        public List<string> MatchedBy { get; set; } = new List<string>();
    }

    internal sealed class SemanticDiffSummary
    {
        public int ComponentsFrom { get; set; }
        public int ComponentsTo { get; set; }
        public int ComponentsAfterMerge { get; set; }
        public int EquivalenceClasses { get; set; }
        public int DuplicatesMerged { get; set; }
        public int Unchanged { get; set; }
        public int Added { get; set; }
        public int Removed { get; set; }
        public int Modified { get; set; }
        public int VersionChanged { get; set; }
        public int NamespaceChanged { get; set; }
        public int Renamed { get; set; }
        public int Split { get; set; }
        public int Merged { get; set; }
        public int ManyToMany { get; set; }
        public int NoiseRows { get; set; }
        public int NoiseFiltered { get; set; }
    }

    internal sealed class SemanticDiffResult
    {
        public List<SemanticDiffRow> ComponentEquivalenceClasses { get; set; } = new List<SemanticDiffRow>();
        public SemanticDiffSummary Summary { get; set; } = new SemanticDiffSummary();
    }
}

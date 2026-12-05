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
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using CycloneDX.Models;

namespace CycloneDX.Cli.Semantic
{
    internal static class SemanticDiffEngine
    {
        private const int CoarseKeyThreshold = 64;
        private const int PostMatchTokenThreshold = 64;
        private const int PostMatchCandidateLimit = 128;
        private const int PostMatchNameBucketLimit = 128;

        /// <summary>
        /// Compare two BOMs semantically.
        ///
        /// The stages are deliberately ordered:
        /// 1. normalize and merge duplicate components on each side,
        /// 2. build identifier/dependency equivalence classes,
        /// 3. perform bounded dependency/name-prefix matching for leftovers,
        /// 4. compare within the already-merged equivalence classes.
        /// </summary>
        public static SemanticDiffResult Compare(Bom fromBom, Bom toBom, bool noiseFilter)
        {
            var fromSide = CollectAndMerge(fromBom, true);
            var toSide = CollectAndMerge(toBom, false);

            var allNodes = new List<ComponentNode>(fromSide.Nodes.Count + toSide.Nodes.Count);
            allNodes.AddRange(fromSide.Nodes);
            allNodes.AddRange(toSide.Nodes);
            for (var i = 0; i < allNodes.Count; i++)
            {
                allNodes[i].Id = i;
            }

            AddDependencyContext(fromBom, fromSide);
            AddDependencyContext(toBom, toSide);

            var unionFind = new UnionFind(allNodes.Count);
            var occurrences = BuildIndexAndUnion(allNodes, unionFind);
            var postMatches = PostMatchLeftovers(allNodes, unionFind);

            return BuildResult(
                allNodes,
                unionFind,
                occurrences,
                postMatches,
                fromSide,
                toSide,
                noiseFilter);
        }

        private static SideCollection CollectAndMerge(Bom bom, bool isFrom)
        {
            var collection = new SideCollection();
            if (bom?.Components == null) return collection;

            var bySignature = new Dictionary<string, ComponentNode>(StringComparer.Ordinal);
            var visited = new HashSet<Component>(ComponentReferenceComparer.Instance);
            var stack = new Stack<Component>();

            for (var i = bom.Components.Count - 1; i >= 0; i--)
            {
                if (bom.Components[i] != null) stack.Push(bom.Components[i]);
            }

            while (stack.Count > 0)
            {
                var component = stack.Pop();
                if (!visited.Add(component)) continue;

                collection.OriginalCount++;
                var facts = ComponentFacts.Create(component);

                if (bySignature.TryGetValue(facts.ExactSignature, out var existing))
                {
                    existing.OccurrenceCount++;
                    collection.DuplicatesMerged++;
                    collection.AddReference(component, existing);
                }
                else
                {
                    var node = new ComponentNode
                    {
                        Id = -1,
                        From = isFrom,
                        Facts = facts
                    };
                    bySignature.Add(facts.ExactSignature, node);
                    collection.Nodes.Add(node);
                    collection.AddReference(component, node);
                }

                if (component.Components != null)
                {
                    for (var i = component.Components.Count - 1; i >= 0; i--)
                    {
                        if (component.Components[i] != null) stack.Push(component.Components[i]);
                    }
                }
            }

            return collection;
        }

        private static void AddDependencyContext(Bom bom, SideCollection side)
        {
            if (bom?.Dependencies == null || side.Nodes.Count == 0) return;

            void AddEdge(string sourceRef, string targetRef)
            {
                if (string.IsNullOrWhiteSpace(sourceRef) || string.IsNullOrWhiteSpace(targetRef)) return;
                var sourceNode = side.ResolveReference(sourceRef);
                var targetNode = side.ResolveReference(targetRef);
                var sourceToken = sourceNode?.Facts.GetNeighborToken()
                    ?? ("r:" + ComponentFacts.Normalize(sourceRef));
                var targetToken = targetNode?.Facts.GetNeighborToken()
                    ?? ("r:" + ComponentFacts.Normalize(targetRef));

                if (sourceNode != null) sourceNode.Facts.OutDependencyTokens.Add(targetToken);
                if (targetNode != null) targetNode.Facts.InDependencyTokens.Add(sourceToken);
            }

            void Walk(Dependency dependency)
            {
                if (dependency == null) return;
                if (dependency.Dependencies != null)
                {
                    foreach (var child in dependency.Dependencies)
                    {
                        if (child == null) continue;
                        AddEdge(dependency.Ref, child.Ref);
                        Walk(child);
                    }
                }
            }

            foreach (var dependency in bom.Dependencies)
            {
                Walk(dependency);
            }

            foreach (var node in side.Nodes)
            {
                SortAndDedupe(node.Facts.OutDependencyTokens);
                SortAndDedupe(node.Facts.InDependencyTokens);
            }
        }

        private static Dictionary<string, List<int>> BuildIndexAndUnion(List<ComponentNode> nodes, UnionFind unionFind)
        {
            var occurrences = new Dictionary<string, List<int>>(StringComparer.Ordinal);

            foreach (var node in nodes)
            {
                foreach (var key in node.Facts.Keys)
                {
                    if (key.Key == null) continue;
                    if (!occurrences.TryGetValue(key.Key, out var list))
                    {
                        list = new List<int>();
                        occurrences.Add(key.Key, list);
                    }
                    list.Add(node.Id);
                }
            }

            foreach (var entry in occurrences)
            {
                var list = entry.Value;
                if (list.Count < 2) continue;

                var strength = GetKeyStrength(entry.Key);
                var shouldUnion = strength switch
                {
                    IdentityStrength.Strong => true,
                    IdentityStrength.Package => true,
                    IdentityStrength.Coarse => list.Count <= CoarseKeyThreshold,
                    IdentityStrength.Dependency => list.Count <= CoarseKeyThreshold,
                    _ => false
                };

                if (!shouldUnion) continue;
                for (var i = 1; i < list.Count; i++)
                {
                    unionFind.Union(list[0], list[i]);
                }
            }

            return occurrences;
        }

        private static IdentityStrength GetKeyStrength(string key)
        {
            if (key.StartsWith("purl-base:", StringComparison.Ordinal)
                || key.StartsWith("cpe-base:", StringComparison.Ordinal)
                || key.StartsWith("pkgname:", StringComparison.Ordinal)
                || key.StartsWith("ref:", StringComparison.Ordinal))
            {
                return IdentityStrength.Package;
            }
            if (key.StartsWith("purl-name:", StringComparison.Ordinal)
                || key.StartsWith("cpe-name:", StringComparison.Ordinal)
                || key.StartsWith("swid-name:", StringComparison.Ordinal)
                || key.StartsWith("name:", StringComparison.Ordinal))
            {
                return IdentityStrength.Coarse;
            }
            return IdentityStrength.Strong;
        }

        private readonly struct PostMatchRecord
        {
            public PostMatchRecord(int fromId, int toId, bool dependencyOverlap, bool namePrefix)
            {
                FromId = fromId;
                ToId = toId;
                DependencyOverlap = dependencyOverlap;
                NamePrefix = namePrefix;
            }

            public int FromId { get; }
            public int ToId { get; }
            public bool DependencyOverlap { get; }
            public bool NamePrefix { get; }
        }

        private static List<PostMatchRecord> PostMatchLeftovers(List<ComponentNode> nodes, UnionFind unionFind)
        {
            var records = new List<PostMatchRecord>();
            if (nodes.Count == 0) return records;

            var rootCounts = new Dictionary<int, (int From, int To)>();
            foreach (var node in nodes)
            {
                var root = unionFind.Find(node.Id);
                rootCounts.TryGetValue(root, out var counts);
                rootCounts[root] = node.From
                    ? (counts.From + 1, counts.To)
                    : (counts.From, counts.To + 1);
            }

            var fromOnly = new List<ComponentNode>();
            var toOnly = new List<ComponentNode>();
            var toOnlyIds = new HashSet<int>();
            foreach (var node in nodes)
            {
                var counts = rootCounts[unionFind.Find(node.Id)];
                if (node.From && counts.To == 0)
                {
                    fromOnly.Add(node);
                }
                else if (!node.From && counts.From == 0)
                {
                    toOnly.Add(node);
                    toOnlyIds.Add(node.Id);
                }
            }

            if (toOnly.Count == 0) return records;

            var tokenIndex = new Dictionary<string, List<ComponentNode>>(StringComparer.Ordinal);
            var nameBucket = new Dictionary<string, List<ComponentNode>>(StringComparer.Ordinal);

            foreach (var node in toOnly)
            {
                foreach (var token in EnumerateTokens(node.Facts))
                {
                    if (!tokenIndex.TryGetValue(token, out var list))
                    {
                        list = new List<ComponentNode>();
                        tokenIndex.Add(token, list);
                    }
                    list.Add(node);
                }

                var bucketKey = (node.Facts.Type ?? string.Empty) + "|" + (node.Facts.Group ?? string.Empty);
                if (!nameBucket.TryGetValue(bucketKey, out var bucket))
                {
                    bucket = new List<ComponentNode>();
                    nameBucket.Add(bucketKey, bucket);
                }
                bucket.Add(node);
            }

            foreach (var fromNode in fromOnly)
            {
                var candidates = new HashSet<int>();
                foreach (var token in EnumerateTokens(fromNode.Facts))
                {
                    if (!tokenIndex.TryGetValue(token, out var list) || list.Count > PostMatchTokenThreshold) continue;
                    foreach (var candidate in list)
                    {
                        if (candidates.Count >= PostMatchCandidateLimit) break;
                        candidates.Add(candidate.Id);
                    }
                    if (candidates.Count >= PostMatchCandidateLimit) break;
                }

                var bucketKey = (fromNode.Facts.Type ?? string.Empty) + "|" + (fromNode.Facts.Group ?? string.Empty);
                if (nameBucket.TryGetValue(bucketKey, out var nameCandidates)
                    && nameCandidates.Count <= PostMatchNameBucketLimit)
                {
                    foreach (var candidate in nameCandidates)
                    {
                        if (candidates.Count >= PostMatchCandidateLimit) break;
                        candidates.Add(candidate.Id);
                    }
                }

                var best = default(ComponentNode);
                var bestScore = double.MinValue;
                var splitCandidates = new List<ComponentNode>();

                foreach (var candidateId in candidates)
                {
                    if (!toOnlyIds.Contains(candidateId)) continue;
                    var toNode = nodes[candidateId];
                    if (unionFind.Find(fromNode.Id) == unionFind.Find(toNode.Id)) continue;
                    if (!TryScore(fromNode.Facts, toNode.Facts, out var score, out var dependencyOverlap, out var namePrefix)) continue;

                    if (score > bestScore)
                    {
                        bestScore = score;
                        best = toNode;
                    }

                    if (namePrefix && IsLongerNamePrefix(fromNode.Facts.Name, toNode.Facts.Name))
                    {
                        splitCandidates.Add(toNode);
                    }
                }

                if (best == null) continue;

                if (splitCandidates.Count > 1)
                {
                    splitCandidates.Sort((a, b) => string.CompareOrdinal(a.Facts.Display, b.Facts.Display));
                    var splitCount = 0;
                    foreach (var candidate in splitCandidates)
                    {
                        if (splitCount >= 8) break;
                        unionFind.Union(fromNode.Id, candidate.Id);
                        records.Add(new PostMatchRecord(
                            fromNode.Id,
                            candidate.Id,
                            HasTokenOverlap(fromNode.Facts, candidate.Facts),
                            true));
                        splitCount++;
                    }
                }
                else
                {
                    unionFind.Union(fromNode.Id, best.Id);
                    records.Add(new PostMatchRecord(
                        fromNode.Id,
                        best.Id,
                        HasTokenOverlap(fromNode.Facts, best.Facts),
                        IsLongerNamePrefix(best.Facts.Name, fromNode.Facts.Name) || IsLongerNamePrefix(fromNode.Facts.Name, best.Facts.Name)));
                }
            }

            if (toOnlyIds.Count > 0)
            {
                var rootsWithFrom = new HashSet<int>();
                var fromNameBucket = new Dictionary<string, List<ComponentNode>>(StringComparer.Ordinal);
                foreach (var node in nodes)
                {
                    if (!node.From) continue;
                    rootsWithFrom.Add(unionFind.Find(node.Id));
                    var key = (node.Facts.Type ?? string.Empty) + "|" + (node.Facts.Group ?? string.Empty);
                    if (!fromNameBucket.TryGetValue(key, out var bucket))
                    {
                        bucket = new List<ComponentNode>();
                        fromNameBucket.Add(key, bucket);
                    }
                    bucket.Add(node);
                }

                foreach (var toNode in toOnly)
                {
                    var toRoot = unionFind.Find(toNode.Id);
                    if (rootsWithFrom.Contains(toRoot)) continue;
                    var key = (toNode.Facts.Type ?? string.Empty) + "|" + (toNode.Facts.Group ?? string.Empty);
                    if (!fromNameBucket.TryGetValue(key, out var candidates)
                        || candidates.Count > PostMatchNameBucketLimit) continue;

                    var attached = 0;
                    foreach (var fromNode in candidates)
                    {
                        if (attached >= 8) break;
                        if (!CanAttachSplitPart(fromNode.Facts, toNode.Facts)) continue;
                        rootsWithFrom.Add(unionFind.Find(fromNode.Id));
                        unionFind.Union(fromNode.Id, toNode.Id);
                        records.Add(new PostMatchRecord(
                            fromNode.Id,
                            toNode.Id,
                            HasTokenOverlap(fromNode.Facts, toNode.Facts),
                            true));
                        attached++;
                    }
                }
            }

            return records;
        }

        private static bool CanAttachSplitPart(ComponentFacts from, ComponentFacts to)
        {
            if (!string.Equals(from.Type, to.Type, StringComparison.Ordinal)) return false;
            if (!string.Equals(from.Group, to.Group, StringComparison.Ordinal)) return false;
            if (!string.Equals(from.Version, to.Version, StringComparison.Ordinal)) return false;
            if (!IsNamePrefix(from.Name, to.Name)) return false;

            if (from.OutDependencyTokens.Count == 0 && from.InDependencyTokens.Count == 0
                && to.OutDependencyTokens.Count == 0 && to.InDependencyTokens.Count == 0)
            {
                return true;
            }
            return HasTokenOverlap(from, to);
        }

        private static bool TryScore(
            ComponentFacts from,
            ComponentFacts to,
            out double score,
            out bool dependencyOverlap,
            out bool namePrefix)
        {
            score = 0;
            dependencyOverlap = false;
            namePrefix = false;

            if (!string.Equals(from.Type, to.Type, StringComparison.Ordinal)) return false;

            var sharedOut = CountIntersection(from.OutDependencyTokens, to.OutDependencyTokens);
            var sharedIn = CountIntersection(from.InDependencyTokens, to.InDependencyTokens);
            var shared = sharedOut + sharedIn;
            var union = from.OutDependencyTokens.Count + to.OutDependencyTokens.Count - sharedOut
                + from.InDependencyTokens.Count + to.InDependencyTokens.Count - sharedIn;
            var jaccard = union == 0 ? 0 : (double)shared / union;

            namePrefix = IsLongerNamePrefix(from.Name, to.Name)
                || IsLongerNamePrefix(to.Name, from.Name)
                || IsNamePrefix(from.Name, to.Name);
            dependencyOverlap = shared > 0;

            var sameNamespace = string.Equals(from.Group, to.Group, StringComparison.Ordinal);
            var sameVersion = string.Equals(from.Version, to.Version, StringComparison.Ordinal);
            var samePurlName = string.Equals(from.PurlName, to.PurlName, StringComparison.Ordinal);
            var sameName = string.Equals(from.Name, to.Name, StringComparison.Ordinal);

            var qualifies = jaccard >= 0.75
                || (jaccard >= 0.35 && (namePrefix || (sameNamespace && samePurlName)))
                || (jaccard > 0 && namePrefix)
                || (jaccard == 0 && namePrefix && sameNamespace && sameVersion
                    && from.Name != null && from.Name.Length >= 3)
                || (jaccard == 0 && samePurlName && sameVersion)
                || (jaccard == 0 && sameName && sameNamespace && sameVersion);

            if (!qualifies) return false;

            score = jaccard * 10
                + (namePrefix ? 3 : 0)
                + (sameNamespace ? 1 : 0)
                + (sameVersion ? 1 : 0)
                + (samePurlName ? 2 : 0);
            return true;
        }

        private static bool HasTokenOverlap(ComponentFacts from, ComponentFacts to)
        {
            return CountIntersection(from.OutDependencyTokens, to.OutDependencyTokens) > 0
                || CountIntersection(from.InDependencyTokens, to.InDependencyTokens) > 0;
        }

        private static int CountIntersection(List<string> left, List<string> right)
        {
            var leftIndex = 0;
            var rightIndex = 0;
            var count = 0;
            while (leftIndex < left.Count && rightIndex < right.Count)
            {
                var compare = string.CompareOrdinal(left[leftIndex], right[rightIndex]);
                if (compare == 0)
                {
                    count++;
                    leftIndex++;
                    rightIndex++;
                }
                else if (compare < 0)
                {
                    leftIndex++;
                }
                else
                {
                    rightIndex++;
                }
            }
            return count;
        }

        private static bool IsNamePrefix(string shorter, string longer)
        {
            if (string.IsNullOrEmpty(shorter) || string.IsNullOrEmpty(longer)) return false;
            if (shorter.Length >= longer.Length) return false;
            if (!longer.StartsWith(shorter, StringComparison.Ordinal)) return false;

            var next = longer[shorter.Length];
            return next == '-' || next == '_' || next == '.' || next == '/' || next == ':' || next == '@'
                || char.IsDigit(next);
        }

        private static bool IsLongerNamePrefix(string shorter, string longer)
        {
            return IsNamePrefix(shorter, longer);
        }

        private static IEnumerable<string> EnumerateTokens(ComponentFacts facts)
        {
            foreach (var token in facts.OutDependencyTokens) yield return token;
            foreach (var token in facts.InDependencyTokens) yield return token;
        }

        private static SemanticDiffResult BuildResult(
            List<ComponentNode> nodes,
            UnionFind unionFind,
            Dictionary<string, List<int>> occurrences,
            List<PostMatchRecord> postMatches,
            SideCollection fromSide,
            SideCollection toSide,
            bool noiseFilter)
        {
            var result = new SemanticDiffResult();
            var summary = result.Summary;
            summary.ComponentsFrom = fromSide.OriginalCount;
            summary.ComponentsTo = toSide.OriginalCount;
            summary.ComponentsAfterMerge = nodes.Count;
            summary.DuplicatesMerged = fromSide.DuplicatesMerged + toSide.DuplicatesMerged;

            var rootOf = new int[nodes.Count];
            var isFrom = new bool[nodes.Count];
            for (var i = 0; i < nodes.Count; i++)
            {
                rootOf[i] = unionFind.Find(i);
                isFrom[i] = nodes[i].From;
            }

            var classes = new Dictionary<int, ClassBucket>();
            foreach (var node in nodes)
            {
                var root = rootOf[node.Id];
                if (!classes.TryGetValue(root, out var bucket))
                {
                    bucket = new ClassBucket(root);
                    classes.Add(root, bucket);
                }

                if (node.From) bucket.From.Add(node);
                else bucket.To.Add(node);
            }

            var pending = new List<PendingRow>(classes.Count);
            var evidenceRoots = new HashSet<int>();
            foreach (var bucket in classes.Values)
            {
                var diffType = Classify(bucket, out var noise);
                switch (diffType)
                {
                    case SemanticDiffType.Unchanged: summary.Unchanged++; break;
                    case SemanticDiffType.Added: summary.Added++; break;
                    case SemanticDiffType.Removed: summary.Removed++; break;
                    case SemanticDiffType.Modified: summary.Modified++; break;
                    case SemanticDiffType.VersionChanged: summary.VersionChanged++; break;
                    case SemanticDiffType.NamespaceChanged: summary.NamespaceChanged++; break;
                    case SemanticDiffType.Renamed: summary.Renamed++; break;
                    case SemanticDiffType.Split: summary.Split++; break;
                    case SemanticDiffType.Merged: summary.Merged++; break;
                    case SemanticDiffType.ManyToMany: summary.ManyToMany++; break;
                }

                if (noise) summary.NoiseRows++;
                if (noiseFilter && noise)
                {
                    summary.NoiseFiltered++;
                    continue;
                }

                pending.Add(new PendingRow(bucket, diffType, noise));
                if (bucket.From.Count > 0 && bucket.To.Count > 0)
                {
                    evidenceRoots.Add(bucket.Root);
                }
            }

            var evidence = BuildEvidence(rootOf, isFrom, occurrences, evidenceRoots);
            foreach (var record in postMatches)
            {
                var root = rootOf[record.FromId];
                if (root != rootOf[record.ToId] || !evidenceRoots.Contains(root)) continue;
                if (!evidence.TryGetValue(root, out var matchedBy))
                {
                    matchedBy = new HashSet<string>(StringComparer.Ordinal);
                    evidence.Add(root, matchedBy);
                }
                if (record.DependencyOverlap) matchedBy.Add("dependency");
                if (record.NamePrefix) matchedBy.Add("name-prefix");
            }

            var rows = new List<SemanticDiffRow>(pending.Count);
            foreach (var item in pending)
            {
                var bucket = item.Bucket;
                var row = new SemanticDiffRow
                {
                    DiffType = item.DiffType.ToWireName(),
                    Noise = item.Noise,
                    ComponentsFrom = bucket.From
                        .OrderBy(n => n.Facts.Display, StringComparer.Ordinal)
                        .Select(ToComponentRef)
                        .ToList(),
                    ComponentsTo = bucket.To
                        .OrderBy(n => n.Facts.Display, StringComparer.Ordinal)
                        .Select(ToComponentRef)
                        .ToList()
                };

                if (evidence.TryGetValue(bucket.Root, out var matchedBy))
                {
                    row.MatchedBy = matchedBy.OrderBy(e => e, StringComparer.Ordinal).ToList();
                }
                rows.Add(row);
            }

            rows.Sort((a, b) =>
            {
                var representativeA = a.ComponentsFrom.Count > 0 ? a.ComponentsFrom[0].Display : a.ComponentsTo[0].Display;
                var representativeB = b.ComponentsFrom.Count > 0 ? b.ComponentsFrom[0].Display : b.ComponentsTo[0].Display;
                var compare = string.CompareOrdinal(representativeA, representativeB);
                if (compare != 0) return compare;
                return string.CompareOrdinal(a.DiffType, b.DiffType);
            });

            var included = 0;
            for (var i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                included++;
                row.EquivalenceClass = "ec" + included.ToString("D4", CultureInfo.InvariantCulture);
                result.ComponentEquivalenceClasses.Add(row);
            }
            summary.EquivalenceClasses = included;

            return result;
        }

        private static Dictionary<int, HashSet<string>> BuildEvidence(
            int[] rootOf,
            bool[] isFrom,
            Dictionary<string, List<int>> occurrences,
            HashSet<int> evidenceRoots)
        {
            var evidence = new Dictionary<int, HashSet<string>>();
            foreach (var entry in occurrences)
            {
                var list = entry.Value;
                if (list.Count < 2) continue;

                if (list.Count == 2)
                {
                    var first = list[0];
                    var second = list[1];
                    if (isFrom[first] == isFrom[second]) continue;
                    var root = rootOf[first];
                    if (root != rootOf[second] || !evidenceRoots.Contains(root)) continue;
                    AddEvidence(evidence, root, entry.Key);
                    continue;
                }

                var rootSides = new Dictionary<int, (bool From, bool To)>();
                foreach (var nodeId in list)
                {
                    var root = rootOf[nodeId];
                    if (!evidenceRoots.Contains(root)) continue;
                    rootSides.TryGetValue(root, out var sides);
                    rootSides[root] = isFrom[nodeId]
                        ? (true, sides.To)
                        : (sides.From, true);
                }

                foreach (var pair in rootSides)
                {
                    if (pair.Value.From && pair.Value.To)
                    {
                        AddEvidence(evidence, pair.Key, entry.Key);
                    }
                }
            }
            return evidence;
        }

        private static void AddEvidence(Dictionary<int, HashSet<string>> evidence, int root, string key)
        {
            if (!evidence.TryGetValue(root, out var set))
            {
                set = new HashSet<string>(StringComparer.Ordinal);
                evidence.Add(root, set);
            }
            set.Add(EvidenceKind(key));
        }

        private static string EvidenceKind(string key)
        {
            if (key.StartsWith("purl-", StringComparison.Ordinal)) return "purl";
            if (key.StartsWith("cpe-", StringComparison.Ordinal)) return "cpe";
            if (key.StartsWith("swid:", StringComparison.Ordinal)) return "swid";
            if (key.StartsWith("hash:", StringComparison.Ordinal)) return "hash";
            if (key.StartsWith("content:", StringComparison.Ordinal)) return "content-id";
            if (key.StartsWith("ref:", StringComparison.Ordinal)) return "bom-ref";
            if (key.StartsWith("pkgname:", StringComparison.Ordinal) || key.StartsWith("name:", StringComparison.Ordinal)) return "name";
            if (key.StartsWith("depctx:", StringComparison.Ordinal)) return "dependency";
            return "identifier";
        }

        private static SemanticDiffType Classify(ClassBucket bucket, out bool noise)
        {
            noise = false;
            if (bucket.From.Count == 0) return SemanticDiffType.Added;
            if (bucket.To.Count == 0) return SemanticDiffType.Removed;

            if (bucket.From.Count == 1 && bucket.To.Count == 1)
            {
                var diffType = ClassifyPair(bucket.From[0].Facts, bucket.To[0].Facts, out noise);
                return diffType;
            }

            noise = false;
            if (bucket.From.Count == 1) return SemanticDiffType.Split;
            if (bucket.To.Count == 1) return SemanticDiffType.Merged;
            return SemanticDiffType.ManyToMany;
        }

        private static SemanticDiffType ClassifyPair(ComponentFacts from, ComponentFacts to, out bool noise)
        {
            var nameChanged = !Equal(from.Name, to.Name)
                || (BothHave(from.PurlName, to.PurlName) && !Equal(from.PurlName, to.PurlName))
                || (BothHave(from.CpeProduct, to.CpeProduct) && !Equal(from.CpeProduct, to.CpeProduct));

            var namespaceChanged = !Equal(from.Group, to.Group)
                || (BothHave(from.PurlNamespace, to.PurlNamespace) && !Equal(from.PurlNamespace, to.PurlNamespace))
                || (BothHave(from.CpeVendor, to.CpeVendor) && !Equal(from.CpeVendor, to.CpeVendor));

            var versionChanged = !Equal(from.Version, to.Version);

            var identityChanged = (BothHave(from.PurlBase, to.PurlBase) && !Equal(from.PurlBase, to.PurlBase))
                || (BothHave(from.CpeBase, to.CpeBase) && !Equal(from.CpeBase, to.CpeBase))
                || (BothHave(from.SwidTagId, to.SwidTagId) && !Equal(from.SwidTagId, to.SwidTagId))
                || (from.Purl != null && to.Purl == null)
                || (from.Purl == null && to.Purl != null)
                || (from.Cpe != null && to.Cpe == null)
                || (from.Cpe == null && to.Cpe != null);

            noise = false;

            if (!nameChanged && !namespaceChanged && !versionChanged && !identityChanged)
            {
                noise = true;
                return SemanticDiffType.Unchanged;
            }

            var changedDimensions = (nameChanged ? 1 : 0) + (namespaceChanged ? 1 : 0) + (versionChanged ? 1 : 0);
            if (changedDimensions == 1)
            {
                if (nameChanged) return SemanticDiffType.Renamed;
                if (namespaceChanged) return SemanticDiffType.NamespaceChanged;
                return SemanticDiffType.VersionChanged;
            }

            return SemanticDiffType.Modified;
        }

        private static bool Equal(string left, string right)
        {
            return string.Equals(left, right, StringComparison.Ordinal);
        }

        private static bool BothHave(string left, string right)
        {
            return left != null && right != null;
        }

        private static SemanticComponentRef ToComponentRef(ComponentNode node)
        {
            var component = node.Facts.Component;
            return new SemanticComponentRef
            {
                Type = component.Type.ToString(),
                Group = component.Group,
                Name = component.Name,
                Version = component.Version,
                Purl = component.Purl,
                Cpe = component.Cpe,
                BomRef = component.BomRef,
                Display = node.Facts.Display,
                DuplicateCount = node.OccurrenceCount
            };
        }

        private static void SortAndDedupe(List<string> values)
        {
            if (values.Count == 0) return;
            if (values.Count == 1) return;
            values.Sort(StringComparer.Ordinal);
            var write = 1;
            for (var read = 1; read < values.Count; read++)
            {
                if (string.Equals(values[read], values[write - 1], StringComparison.Ordinal)) continue;
                values[write] = values[read];
                write++;
            }
            if (write < values.Count) values.RemoveRange(write, values.Count - write);
        }

        private sealed class ComponentNode
        {
            public int Id { get; set; }
            public bool From { get; set; }
            public ComponentFacts Facts { get; set; }
            public int OccurrenceCount { get; set; } = 1;
        }

        private sealed class SideCollection
        {
            public List<ComponentNode> Nodes { get; } = new List<ComponentNode>();
            public Dictionary<string, ComponentNode> ReferenceLookup { get; } = new Dictionary<string, ComponentNode>(StringComparer.Ordinal);
            public int OriginalCount { get; set; }
            public int DuplicatesMerged { get; set; }

            public void AddReference(Component component, ComponentNode node)
            {
                AddReference(component.BomRef, node);
                AddReference(component.Purl, node);
            }

            public void AddReference(string reference, ComponentNode node)
            {
                if (string.IsNullOrWhiteSpace(reference)) return;
                reference = reference.Trim();
                ReferenceLookup.TryAdd(reference, node);
            }

            public ComponentNode ResolveReference(string reference)
            {
                if (string.IsNullOrWhiteSpace(reference)) return null;
                reference = reference.Trim();
                if (ReferenceLookup.TryGetValue(reference, out var node)) return node;
                if (reference.StartsWith('#')
                    && ReferenceLookup.TryGetValue(reference.Substring(1), out node)) return node;
                if (ReferenceLookup.TryGetValue("#" + reference, out node)) return node;
                return null;
            }
        }

        private sealed class ClassBucket
        {
            public ClassBucket(int root)
            {
                Root = root;
            }

            public int Root { get; }
            public List<ComponentNode> From { get; } = new List<ComponentNode>();
            public List<ComponentNode> To { get; } = new List<ComponentNode>();
        }

        private readonly struct PendingRow
        {
            public PendingRow(ClassBucket bucket, SemanticDiffType diffType, bool noise)
            {
                Bucket = bucket;
                DiffType = diffType;
                Noise = noise;
            }

            public ClassBucket Bucket { get; }
            public SemanticDiffType DiffType { get; }
            public bool Noise { get; }
        }

        private sealed class ComponentReferenceComparer : IEqualityComparer<Component>
        {
            public static readonly ComponentReferenceComparer Instance = new ComponentReferenceComparer();

            public bool Equals(Component x, Component y)
            {
                return ReferenceEquals(x, y);
            }

            public int GetHashCode(Component obj)
            {
                return RuntimeHelpers.GetHashCode(obj);
            }
        }

        private sealed class UnionFind
        {
            private readonly int[] parent;
            private readonly int[] rank;

            public UnionFind(int size)
            {
                parent = new int[size];
                rank = new int[size];
                for (var i = 0; i < size; i++)
                {
                    parent[i] = i;
                }
            }

            public int Find(int value)
            {
                var root = value;
                while (parent[root] != root)
                {
                    root = parent[root];
                }
                while (parent[value] != value)
                {
                    var next = parent[value];
                    parent[value] = root;
                    value = next;
                }
                return root;
            }

            public void Union(int left, int right)
            {
                var leftRoot = Find(left);
                var rightRoot = Find(right);
                if (leftRoot == rightRoot) return;

                if (rank[leftRoot] < rank[rightRoot])
                {
                    parent[leftRoot] = rightRoot;
                }
                else if (rank[leftRoot] > rank[rightRoot])
                {
                    parent[rightRoot] = leftRoot;
                }
                else
                {
                    parent[rightRoot] = leftRoot;
                    rank[leftRoot]++;
                }
            }
        }
    }
}

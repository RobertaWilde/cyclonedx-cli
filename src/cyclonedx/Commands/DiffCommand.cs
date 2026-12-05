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
using System;
using System.CommandLine;
using System.CommandLine.Invocation;
using System.CommandLine.NamingConventionBinder;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using CycloneDX.Cli.Models;
using CycloneDX.Cli.Semantic;
using CycloneDX.Utils;

namespace CycloneDX.Cli.Commands
{
    internal static class DiffCommand
    {
        internal static void Configure(RootCommand rootCommand)
        {
            var subCommand = new Command("diff", "Generate a BOM diff");
            subCommand.Add(new Argument<string>("from-file", "From BOM filename."));
            subCommand.Add(new Argument<string>("to-file", "To BOM filename."));
            subCommand.Add(new Option<CycloneDXBomFormat>("--from-format", "Specify from file format."));
            subCommand.Add(new Option<CycloneDXBomFormat>("--to-format", "Specify to file format."));
            subCommand.Add(new Option<CommandOutputFormat>("--output-format", "Specify output format (defaults to text)."));
            subCommand.Add(new Option<bool>("--component-versions", "Report component versions that have been added, removed or modified."));
            var semanticOption = new Option<bool>("--semantic", "Use semantic matching based on identifier equivalence classes and dependency relationships.");
            semanticOption.AddAlias("--semantic-matching");
            semanticOption.AddAlias("--semantic-diff");
            subCommand.Add(semanticOption);
            var noiseFilterOption = new Option<bool>("--noise-filter", "Filter noise from semantic results (duplicates, unchanged components and metadata-only changes). This also enables semantic matching.");
            noiseFilterOption.AddAlias("--filter-noise");
            subCommand.Add(noiseFilterOption);
            subCommand.Handler = CommandHandler.Create<DiffCommandOptions>(Diff);
            rootCommand.Add(subCommand);
        }

        public static async Task<int> Diff(DiffCommandOptions options)
        {
            var fromBom = await CliUtils.InputBomHelper(options.FromFile, options.FromFormat).ConfigureAwait(false);
            if (fromBom == null) return (int)ExitCode.ParameterValidationError;
            var toBom = await CliUtils.InputBomHelper(options.ToFile, options.ToFormat).ConfigureAwait(false);
            if (toBom == null) return (int)ExitCode.ParameterValidationError;

            var result = new DiffResult();

            if (options.ComponentVersions)
            {
                result.ComponentVersions = CycloneDXUtils.ComponentVersionDiff(fromBom, toBom);
            }

            if (options.Semantic || options.NoiseFilter)
            {
                result.Semantic = SemanticDiffEngine.Compare(fromBom, toBom, options.NoiseFilter);
            }

            if (options.OutputFormat == CommandOutputFormat.json)
            {
                var jsonOptions = new JsonSerializerOptions
                {
                    WriteIndented = true,
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
                };

                #pragma warning disable IL2026
                Console.WriteLine(JsonSerializer.Serialize<DiffResult>(result, Json.Utils.GetJsonSerializerOptions()));
                #pragma warning restore IL2026
            }
            else
            {
                if (result.ComponentVersions != null)
                {
                    Console.WriteLine("Component versions that have changed:");
                    Console.WriteLine();

                    var changes = false;
                    foreach (var entry in result.ComponentVersions)
                    {
                        var componentDiffItem = entry.Value;
                        if (componentDiffItem.Added.Count > 0 || componentDiffItem.Removed.Count > 0)
                        {
                            changes = true;
                            foreach (var component in componentDiffItem.Removed)
                            {
                                Console.WriteLine($"- {component.Group} {component.Name} @ {component.Version}");
                            }
                            foreach (var component in componentDiffItem.Unchanged)
                            {
                                Console.WriteLine($"= {component.Group} {component.Name} @ {component.Version}");
                            }
                            foreach (var component in componentDiffItem.Added)
                            {
                                Console.WriteLine($"+ {component.Group} {component.Name} @ {component.Version}");
                            }
                            Console.WriteLine();
                        }
                    }

                    if (!changes)
                    {
                        Console.WriteLine("None");
                    }
                    
                    Console.WriteLine();
                }

                if (result.Semantic != null)
                {
                    WriteSemanticDiff(result.Semantic);
                }
            }

            return (int)ExitCode.Ok;
        }

        private static void WriteSemanticDiff(SemanticDiffResult result)
        {
            Console.WriteLine("Component equivalence classes:");
            Console.WriteLine();

            if (result.ComponentEquivalenceClasses.Count == 0)
            {
                Console.WriteLine("None");
                Console.WriteLine();
                return;
            }

            Console.WriteLine($"{"Component",-70}  {"Equivalence Class",-17}  {"Diff Type",-18}  {"Noise",-5}  Matched By");
            Console.WriteLine(new string('-', 160));

            foreach (var row in result.ComponentEquivalenceClasses)
            {
                var fromText = row.ComponentsFrom.Count == 0
                    ? null
                    : string.Join(" + ", row.ComponentsFrom.Select(c => c.Display));
                var toText = row.ComponentsTo.Count == 0
                    ? null
                    : string.Join(" + ", row.ComponentsTo.Select(c => c.Display));
                var componentText = fromText != null && toText != null
                    ? fromText + " -> " + toText
                    : fromText ?? toText;

                Console.WriteLine($"{componentText,-70}  {row.EquivalenceClass,-17}  {row.DiffType,-18}  {(row.Noise ? "yes" : "no"),-5}  {string.Join(", ", row.MatchedBy)}");
            }

            var summary = result.Summary;
            Console.WriteLine();
            Console.WriteLine($"Summary: {summary.EquivalenceClasses} equivalence classes, "
                + $"{summary.VersionChanged} version changes, {summary.NamespaceChanged} namespace changes, "
                + $"{summary.Renamed} renames, {summary.Split} splits, {summary.Merged} merges, "
                + $"{summary.ManyToMany} many-to-many, {summary.Added} added, {summary.Removed} removed, "
                + $"{summary.Unchanged} unchanged, {summary.NoiseRows} noise"
                + (summary.NoiseFiltered > 0 ? $", {summary.NoiseFiltered} filtered" : string.Empty));
            if (summary.DuplicatesMerged > 0)
            {
                Console.WriteLine($"Merged {summary.DuplicatesMerged} duplicate component(s) before comparison.");
            }
            Console.WriteLine();
        }
    }
}

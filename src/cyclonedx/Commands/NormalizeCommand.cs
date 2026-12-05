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
using System.CommandLine;
using System.CommandLine.Invocation;
using System.CommandLine.NamingConventionBinder;
using System.Text.Json;
using System.Threading.Tasks;
using CycloneDX.Cli.Models;
using CycloneDX.Utils;

namespace CycloneDX.Cli.Commands
{
    internal static class NormalizeCommand
    {
        internal static void Configure(RootCommand rootCommand)
        {
            var subCommand = new Command("normalize", "Normalize component identifiers (purl, CPE, name/version) and report equivalence classes");
            subCommand.Add(new Option<string>("--input-file", "Input BOM filename, will read from stdin if no value provided."));
            subCommand.Add(new Option<CycloneDXBomFormat>("--input-format", "Specify input file format."));
            subCommand.Add(new Option<CommandOutputFormat>("--output-format", "Specify output format (defaults to text)."));
            subCommand.Handler = CommandHandler.Create<NormalizeCommandOptions>(Normalize);
            rootCommand.Add(subCommand);
        }

        public static async Task<int> Normalize(NormalizeCommandOptions options)
        {
            var inputBom = await CliUtils.InputBomHelper(options.InputFile, options.InputFormat).ConfigureAwait(false);
            if (inputBom == null) return (int)ExitCode.ParameterValidationError;

            var result = ComponentIdentityNormalizer.NormalizeComponents(inputBom);

            if (options.OutputFormat == CommandOutputFormat.json)
            {
                #pragma warning disable IL2026
                Console.WriteLine(JsonSerializer.Serialize<NormalizationResult>(result, Json.Utils.GetJsonSerializerOptions()));
                #pragma warning restore IL2026
            }
            else
            {
                Console.WriteLine("Component identifier mappings (original -> canonical -> equivalence class):");
                Console.WriteLine();
                if (result.IdentifierMappings.Count == 0)
                {
                    Console.WriteLine("None");
                }
                else
                {
                    foreach (var mapping in result.IdentifierMappings)
                    {
                        Console.Write(mapping.OriginalIdentifier);
                        Console.Write(" -> ");
                        Console.Write(mapping.CanonicalIdentifier);
                        Console.Write(" -> ");
                        Console.Write(mapping.EquivalenceClass);
                        if (mapping.Preserved)
                        {
                            Console.Write(" (preserved, normalization failed)");
                        }
                        if (mapping.Aliases != null)
                        {
                            Console.Write(" [aliases: ");
                            Console.Write(string.Join(", ", mapping.Aliases));
                            Console.Write(']');
                        }
                        Console.WriteLine();
                    }
                }
                Console.WriteLine();

                Console.WriteLine("Equivalence classes:");
                Console.WriteLine();
                if (result.EquivalenceClasses.Count == 0)
                {
                    Console.WriteLine("None");
                }
                else
                {
                    foreach (var equivalenceClass in result.EquivalenceClasses)
                    {
                        Console.Write(equivalenceClass.Id);
                        Console.Write(" ");
                        Console.Write(equivalenceClass.CanonicalIdentifier);
                        Console.Write(" members:");
                        foreach (var member in equivalenceClass.Members)
                        {
                            Console.Write(" ");
                            Console.Write(member);
                        }
                        Console.WriteLine();
                    }
                }
                Console.WriteLine();
            }

            return (int)ExitCode.Ok;
        }
    }
}

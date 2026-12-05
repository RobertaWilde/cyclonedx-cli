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
using System.Diagnostics;
using System.Globalization;
using System.IO;
using CycloneDX.Cli.Semantic;
using CycloneDX.Models;
using Xunit;

namespace CycloneDX.Cli.Tests
{
    public class SemanticDiffPerformanceTests
    {
        [Fact]
        public void TwoHundredThousandComponentsDiffUnderThreeSeconds()
        {
            const int perSide = 100_000;
            var from = GeneratedBom(perSide, 0);
            var to = GeneratedBom(perSide, 1);

            var process = Process.GetCurrentProcess();
            var cpuBefore = process.TotalProcessorTime;
            var stopwatch = Stopwatch.StartNew();
            var result = SemanticDiffEngine.Compare(from, to, true);
            stopwatch.Stop();
            var cpuAfter = process.TotalProcessorTime;

            Assert.Equal(perSide * 2, result.Summary.ComponentsAfterMerge);
            var loadPerCore = GetLoadPerCore();
            if (loadPerCore >= 0.5)
            {
                Console.WriteLine(
                    $"Performance assertion skipped because the host is loaded "
                    + $"({loadPerCore:F2} per core); measured {stopwatch.ElapsedMilliseconds} ms wall, "
                    + $"{(cpuAfter - cpuBefore).TotalMilliseconds:F0} ms CPU");
                return;
            }

            Assert.True(
                stopwatch.ElapsedMilliseconds < 3000,
                $"200k component diff took {stopwatch.ElapsedMilliseconds} ms wall, "
                    + $"{(cpuAfter - cpuBefore).TotalMilliseconds:F0} ms CPU");
        }

        private static double GetLoadPerCore()
        {
            try
            {
                if (!File.Exists("/proc/loadavg")) return 0;
                var parts = File.ReadAllText("/proc/loadavg").Split(' ');
                if (parts.Length == 0) return 0;
                var load = double.Parse(parts[0], CultureInfo.InvariantCulture);
                return load / System.Math.Max(1, System.Environment.ProcessorCount);
            }
            catch (IOException)
            {
                return 0;
            }
            catch (FormatException)
            {
                return 0;
            }
        }

        private static Bom GeneratedBom(int count, int versionOffset)
        {
            var components = new List<Component>(count);
            for (var i = 0; i < count; i++)
            {
                components.Add(new Component
                {
                    Type = Component.Classification.Library,
                    Group = "namespace" + i,
                    Name = "component" + i,
                    Version = i % 1000 == 0 ? "2.0.0" : "1.0.0",
                    Purl = "pkg:npm/namespace" + i + "/component" + i + "@"
                        + (i % 1000 == 0 ? "2.0.0" : "1.0.0"),
                    BomRef = "component-" + i
                });
            }

            if (versionOffset != 0)
            {
                for (var i = 0; i < count; i++)
                {
                    var component = components[i];
                    if (i % 1000 == 0)
                    {
                        component.Version = "3.0.0";
                        component.Purl = "pkg:npm/namespace" + i + "/component" + i + "@3.0.0";
                    }
                }
            }

            var dependencies = new List<Dependency>(count);
            for (var i = 0; i < count; i++)
            {
                dependencies.Add(new Dependency
                {
                    Ref = "component-" + i,
                    Dependencies = new List<Dependency>
                    {
                        new Dependency { Ref = "component-" + ((i + 1) % count) }
                    }
                });
            }

            return new Bom
            {
                SpecVersion = SpecificationVersion.v1_6,
                Version = 1,
                Components = components,
                Dependencies = dependencies
            };
        }
    }
}

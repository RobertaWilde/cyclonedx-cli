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

namespace CycloneDX.Cli.Models
{
    internal class NormalizationResult
    {
        public List<IdentifierMapping> IdentifierMappings { get; set; }
        public List<EquivalenceClass> EquivalenceClasses { get; set; }
    }

    internal class IdentifierMapping
    {
        public string OriginalIdentifier { get; set; }
        public string CanonicalIdentifier { get; set; }
        public string EquivalenceClass { get; set; }
        public string Source { get; set; }
        public bool Preserved { get; set; }
        public List<string> Aliases { get; set; }
    }

    internal class EquivalenceClass
    {
        public string Id { get; set; }
        public string CanonicalIdentifier { get; set; }
        public bool Preserved { get; set; }
        public List<string> Members { get; set; }
    }
}

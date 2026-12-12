using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace ProxyPicker.Core.Yaml
{
    public abstract class YamlNode
    {
        public int LineNumber { get; set; }
    }

    public sealed class YamlScalarNode : YamlNode
    {
        public string Value { get; set; } = "";
        public bool IsNull { get; set; }
    }

    public sealed class YamlSequenceNode : YamlNode
    {
        public List<YamlNode> Items { get; } = new List<YamlNode>();
    }

    public sealed class YamlMappingNode : YamlNode
    {
        public List<KeyValuePair<string, YamlNode>> Entries { get; } = new List<KeyValuePair<string, YamlNode>>();

        public void Set(string key, YamlNode value)
        {
            if (key == null) return;
            for (int i = 0; i < Entries.Count; i++)
            {
                if (string.Equals(Entries[i].Key, key, StringComparison.OrdinalIgnoreCase))
                {
                    Entries[i] = new KeyValuePair<string, YamlNode>(key, value);
                    return;
                }
            }
            Entries.Add(new KeyValuePair<string, YamlNode>(key, value));
        }

        public void SetIfAbsent(string key, YamlNode value)
        {
            if (key == null || TryGet(key, out _)) return;
            Entries.Add(new KeyValuePair<string, YamlNode>(key, value));
        }

        public bool TryGet(string key, out YamlNode value)
        {
            if (key != null)
            {
                for (int i = 0; i < Entries.Count; i++)
                {
                    if (string.Equals(Entries[i].Key, key, StringComparison.OrdinalIgnoreCase))
                    {
                        value = Entries[i].Value;
                        return true;
                    }
                }
            }
            value = null;
            return false;
        }

        public string GetString(string key, string fallback = "")
        {
            YamlNode n;
            if (TryGet(key, out n) && n is YamlScalarNode sc && !sc.IsNull)
                return sc.Value ?? "";
            return fallback;
        }

        public int GetInt(string key, int fallback = -1)
        {
            string s = GetString(key, "").Trim();
            int v;
            return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v) ? v : fallback;
        }

        public YamlSequenceNode GetSequence(string key)
        {
            YamlNode n;
            return TryGet(key, out n) ? (n as YamlSequenceNode) : null;
        }

        public YamlMappingNode GetMapping(string key)
        {
            YamlNode n;
            return TryGet(key, out n) ? (n as YamlMappingNode) : null;
        }
    }

    /// <summary>顶层 YAML 区块在原文中的精确行号跨度，用于保真增量补丁定位。</summary>
    public sealed class TopLevelSectionSpan
    {
        public string Key { get; set; } = "";
        public int HeaderLineIndex { get; set; }
        public int EndLineIndex { get; set; }
        public int FirstBlockItemIndent { get; set; } = -1;
        public bool IsInlineFlowSequence { get; set; }
        public bool IsNullOrEmptyScalar { get; set; }
    }

    public sealed class YamlDocument
    {
        public YamlMappingNode Root { get; set; } = new YamlMappingNode();
        public Dictionary<string, TopLevelSectionSpan> TopLevelSections { get; } = new Dictionary<string, TopLevelSectionSpan>(StringComparer.OrdinalIgnoreCase);
        public List<string> ParseErrors { get; } = new List<string>();
        public bool HasErrors => ParseErrors.Count > 0;
    }

    /// <summary>
    /// 零外部依赖的结构化 YAML 1.2 子集 AST 解析器：
    /// 完整支持任意缩进（0/2/4/混合）、Block/Flow 嵌套集合（含跨行 Flow）、单双引号转义、
    /// 行尾注释防引号内误剥、多行块标量（| / &gt;）、YAML Anchor (&amp;a) / Alias (*a) / Merge Key (&lt;&lt;: *a / &lt;&lt;: [*a, *b])、
    /// UTF-8 BOM、文档分隔符（--- / ...）以及顶层区块行号跨度索引。
    /// </summary>
    public static class YamlAst
    {
        sealed class LineRec
        {
            public int Index;
            public int LineNo;
            public string Raw;
            public int Indent;
            public string Trimmed;
            public bool IsBlankOrComment;
        }

        sealed class ParserState
        {
            public List<LineRec> Lines = new List<LineRec>();
            public int Pos;
            public Dictionary<string, YamlNode> Anchors = new Dictionary<string, YamlNode>(StringComparer.Ordinal);
            public List<string> Errors = new List<string>();
            public Dictionary<string, TopLevelSectionSpan> TopSections = new Dictionary<string, TopLevelSectionSpan>(StringComparer.OrdinalIgnoreCase);
        }

        public static YamlDocument Parse(string rawYaml)
        {
            var doc = new YamlDocument();
            var st = new ParserState();
            if (string.IsNullOrEmpty(rawYaml)) return doc;

            string text = rawYaml[0] == '\uFEFF' ? rawYaml.Substring(1) : rawYaml;
            string[] split = text.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
            for (int i = 0; i < split.Length; i++)
            {
                string raw = split[i];
                int ind = CountLeadingSpaces(raw);
                string trimmed = raw.Trim();
                bool blank = trimmed.Length == 0 || trimmed[0] == '#';
                st.Lines.Add(new LineRec
                {
                    Index = i,
                    LineNo = i + 1,
                    Raw = raw,
                    Indent = ind,
                    Trimmed = trimmed,
                    IsBlankOrComment = blank
                });
            }

            SkipBlankAndDocStart(st);
            var rootNode = ParseBlockMapping(st, 0, isRoot: true);
            doc.Root = rootNode ?? new YamlMappingNode();
            foreach (var kv in st.TopSections) doc.TopLevelSections[kv.Key] = kv.Value;
            doc.ParseErrors.AddRange(st.Errors);
            return doc;
        }

        static void SkipBlankAndDocStart(ParserState st)
        {
            while (st.Pos < st.Lines.Count)
            {
                var l = st.Lines[st.Pos];
                if (l.IsBlankOrComment || l.Trimmed == "---") { st.Pos++; continue; }
                break;
            }
        }

        static void SkipBlanks(ParserState st)
        {
            while (st.Pos < st.Lines.Count && st.Lines[st.Pos].IsBlankOrComment)
                st.Pos++;
        }

        static YamlMappingNode ParseBlockMapping(ParserState st, int baseIndent, bool isRoot)
        {
            var map = new YamlMappingNode();
            while (st.Pos < st.Lines.Count)
            {
                SkipBlanks(st);
                if (st.Pos >= st.Lines.Count) break;
                var line = st.Lines[st.Pos];
                if (line.Trimmed == "..." || line.Trimmed == "---")
                {
                    if (isRoot) { st.Pos++; break; }
                    break;
                }
                if (line.Indent < baseIndent) break;
                if (line.Indent > baseIndent && !isRoot) break;
                if (IsSequenceItemStart(line.Trimmed)) break;

                string key, rest;
                if (!TrySplitMappingKeyValue(line.Trimmed, out key, out rest))
                {
                    if (isRoot)
                    {
                        st.Errors.Add("Line " + line.LineNo + ": expected mapping key");
                        st.Pos++;
                        continue;
                    }
                    break;
                }

                int headerIdx = line.Index;
                int lineNo = line.LineNo;
                st.Pos++;

                string anchorName;
                rest = ExtractLeadingAnchor(rest, out anchorName);

                YamlNode valNode;
                bool isInlineFlowSeq = false;
                bool isNullOrEmpty = false;
                int firstBlockItemIndent = -1;

                if (string.IsNullOrEmpty(rest))
                {
                    SkipBlanks(st);
                    if (st.Pos < st.Lines.Count)
                    {
                        var next = st.Lines[st.Pos];
                        if (next.Trimmed != "..." && next.Trimmed != "---")
                        {
                            if (IsSequenceItemStart(next.Trimmed) && next.Indent >= line.Indent)
                            {
                                firstBlockItemIndent = next.Indent;
                                valNode = ParseBlockSequence(st, next.Indent);
                            }
                            else if (next.Indent > line.Indent)
                            {
                                valNode = ParseBlockNode(st, next.Indent);
                            }
                            else
                            {
                                isNullOrEmpty = true;
                                valNode = new YamlScalarNode { LineNumber = lineNo, Value = "", IsNull = true };
                            }
                        }
                        else
                        {
                            isNullOrEmpty = true;
                            valNode = new YamlScalarNode { LineNumber = lineNo, Value = "", IsNull = true };
                        }
                    }
                    else
                    {
                        isNullOrEmpty = true;
                        valNode = new YamlScalarNode { LineNumber = lineNo, Value = "", IsNull = true };
                    }
                }
                else if (IsBlockScalarHeader(rest))
                {
                    valNode = ParseBlockScalar(st, line.Indent, rest, lineNo);
                }
                else if (rest[0] == '[' || rest[0] == '{')
                {
                    isInlineFlowSeq = rest[0] == '[';
                    string fullFlow = CollectBalancedFlowText(st, rest, lineNo);
                    valNode = ParseFlowValue(fullFlow, st, lineNo);
                    if (valNode is YamlSequenceNode seq && seq.Items.Count == 0)
                        isNullOrEmpty = true;
                }
                else
                {
                    valNode = ParseInlineScalarOrAlias(rest, st, lineNo);
                    if (valNode is YamlScalarNode sc && sc.IsNull)
                        isNullOrEmpty = true;
                }

                if (!string.IsNullOrEmpty(anchorName) && valNode != null)
                    st.Anchors[anchorName] = valNode;

                ApplyMappingEntry(map, key, valNode);

                if (isRoot && !st.TopSections.ContainsKey(key))
                {
                    st.TopSections[key] = new TopLevelSectionSpan
                    {
                        Key = key,
                        HeaderLineIndex = headerIdx,
                        EndLineIndex = st.Pos,
                        FirstBlockItemIndent = firstBlockItemIndent,
                        IsInlineFlowSequence = isInlineFlowSeq,
                        IsNullOrEmptyScalar = isNullOrEmpty
                    };
                }
            }
            return map;
        }

        static YamlNode ParseBlockNode(ParserState st, int indent)
        {
            SkipBlanks(st);
            if (st.Pos >= st.Lines.Count) return new YamlScalarNode { IsNull = true };
            var line = st.Lines[st.Pos];
            if (line.Indent < indent || line.Trimmed == "..." || line.Trimmed == "---")
                return new YamlScalarNode { IsNull = true };

            if (IsSequenceItemStart(line.Trimmed))
                return ParseBlockSequence(st, line.Indent);

            string k, r;
            if (TrySplitMappingKeyValue(line.Trimmed, out k, out r))
                return ParseBlockMapping(st, line.Indent, isRoot: false);

            st.Pos++;
            string raw = StripInlineComment(line.Trimmed).Trim();
            if (raw.Length > 0 && (raw[0] == '{' || raw[0] == '['))
                return ParseFlowValue(CollectBalancedFlowText(st, raw, line.LineNo), st, line.LineNo);
            return ParseInlineScalarOrAlias(raw, st, line.LineNo);
        }

        static YamlSequenceNode ParseBlockSequence(ParserState st, int seqIndent)
        {
            var seq = new YamlSequenceNode();
            while (st.Pos < st.Lines.Count)
            {
                SkipBlanks(st);
                if (st.Pos >= st.Lines.Count) break;
                var line = st.Lines[st.Pos];
                if (line.Trimmed == "..." || line.Trimmed == "---") break;
                if (line.Indent != seqIndent || !IsSequenceItemStart(line.Trimmed)) break;

                int lineNo = line.LineNo;
                string afterDashRaw = line.Trimmed.Length > 1 ? line.Trimmed.Substring(1) : "";
                int spacesAfterDash = 0;
                while (spacesAfterDash < afterDashRaw.Length && afterDashRaw[spacesAfterDash] == ' ') spacesAfterDash++;
                int itemContentIndent = line.Indent + 1 + Math.Max(1, spacesAfterDash);
                string afterDash = StripInlineComment(afterDashRaw).Trim();
                st.Pos++;

                string anchorName;
                afterDash = ExtractLeadingAnchor(afterDash, out anchorName);

                YamlNode itemNode;
                if (string.IsNullOrEmpty(afterDash))
                {
                    SkipBlanks(st);
                    if (st.Pos < st.Lines.Count && st.Lines[st.Pos].Indent > seqIndent)
                        itemNode = ParseBlockNode(st, st.Lines[st.Pos].Indent);
                    else
                        itemNode = new YamlScalarNode { LineNumber = lineNo, IsNull = true };
                }
                else if (afterDash[0] == '{' || afterDash[0] == '[')
                {
                    string fullFlow = CollectBalancedFlowText(st, afterDash, lineNo);
                    itemNode = ParseFlowValue(fullFlow, st, lineNo);
                }
                else if (IsSequenceItemStart(afterDash))
                {
                    // 紧凑嵌套序列 "- - x"
                    var innerSeq = new YamlSequenceNode { LineNumber = lineNo };
                    innerSeq.Items.Add(ParseInlineScalarOrAlias(afterDash.Substring(1).Trim(), st, lineNo));
                    itemNode = innerSeq;
                }
                else
                {
                    string mk, mv;
                    if (TrySplitMappingKeyValue(afterDash, out mk, out mv))
                    {
                        var itemMap = new YamlMappingNode { LineNumber = lineNo };
                        string valAnchor;
                        mv = ExtractLeadingAnchor(mv, out valAnchor);
                        YamlNode firstVal;
                        if (string.IsNullOrEmpty(mv))
                        {
                            SkipBlanks(st);
                            if (st.Pos < st.Lines.Count && st.Lines[st.Pos].Indent >= itemContentIndent)
                            {
                                var next = st.Lines[st.Pos];
                                if (IsSequenceItemStart(next.Trimmed))
                                    firstVal = ParseBlockSequence(st, next.Indent);
                                else if (next.Indent > itemContentIndent)
                                    firstVal = ParseBlockNode(st, next.Indent);
                                else
                                    firstVal = new YamlScalarNode { LineNumber = lineNo, IsNull = true };
                            }
                            else
                            {
                                firstVal = new YamlScalarNode { LineNumber = lineNo, IsNull = true };
                            }
                        }
                        else if (IsBlockScalarHeader(mv))
                        {
                            firstVal = ParseBlockScalar(st, itemContentIndent, mv, lineNo);
                        }
                        else if (mv[0] == '{' || mv[0] == '[')
                        {
                            firstVal = ParseFlowValue(CollectBalancedFlowText(st, mv, lineNo), st, lineNo);
                        }
                        else
                        {
                            firstVal = ParseInlineScalarOrAlias(mv, st, lineNo);
                        }

                        if (!string.IsNullOrEmpty(valAnchor) && firstVal != null)
                            st.Anchors[valAnchor] = firstVal;

                        ApplyMappingEntry(itemMap, mk, firstVal);

                        // 继续解析同级缩进的映射后续字段（如 "- name: foo\n  type: vless\n  server: ..."）
                        SkipBlanks(st);
                        if (st.Pos < st.Lines.Count && st.Lines[st.Pos].Indent > seqIndent && !IsSequenceItemStart(st.Lines[st.Pos].Trimmed))
                        {
                            var restMap = ParseBlockMapping(st, st.Lines[st.Pos].Indent, isRoot: false);
                            if (restMap != null)
                            {
                                foreach (var kv in restMap.Entries)
                                    ApplyMappingEntry(itemMap, kv.Key, kv.Value);
                            }
                        }
                        itemNode = itemMap;
                    }
                    else
                    {
                        itemNode = ParseInlineScalarOrAlias(afterDash, st, lineNo);
                    }
                }

                if (!string.IsNullOrEmpty(anchorName) && itemNode != null)
                    st.Anchors[anchorName] = itemNode;
                if (itemNode != null)
                    seq.Items.Add(itemNode);
            }
            return seq;
        }

        static YamlScalarNode ParseBlockScalar(ParserState st, int parentIndent, string header, int lineNo)
        {
            bool folded = header.Length > 0 && header[0] == '>';
            int blockIndent = -1;
            var buf = new List<string>();
            while (st.Pos < st.Lines.Count)
            {
                var l = st.Lines[st.Pos];
                if (l.Trimmed.Length == 0)
                {
                    buf.Add("");
                    st.Pos++;
                    continue;
                }
                if (l.Indent <= parentIndent) break;
                if (blockIndent < 0) blockIndent = l.Indent;
                if (l.Indent < blockIndent) break;
                buf.Add(l.Raw.Length >= blockIndent ? l.Raw.Substring(blockIndent) : l.Trimmed);
                st.Pos++;
            }
            string val = folded ? string.Join(" ", buf.Select(x => x.Trim()).Where(x => x.Length > 0)) : string.Join("\n", buf).TrimEnd('\n');
            return new YamlScalarNode { LineNumber = lineNo, Value = val };
        }

        static string CollectBalancedFlowText(ParserState st, string initial, int lineNo)
        {
            var sb = new StringBuilder(initial);
            int safety = 0;
            while (!IsFlowBalanced(sb.ToString()) && st.Pos < st.Lines.Count && ++safety < 200)
            {
                string nextLine = StripInlineComment(st.Lines[st.Pos].Trimmed).Trim();
                st.Pos++;
                if (nextLine.Length > 0) sb.Append(' ').Append(nextLine);
            }
            string combined = sb.ToString().Trim();
            if (!IsFlowBalanced(combined))
                st.Errors.Add("Line " + lineNo + ": unclosed flow collection");
            return combined;
        }

        static bool IsFlowBalanced(string text)
        {
            bool inSingle = false, inDouble = false;
            int braces = 0, brackets = 0;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (inDouble)
                {
                    if (c == '\\' && i + 1 < text.Length) { i++; continue; }
                    if (c == '"') inDouble = false;
                    continue;
                }
                if (inSingle)
                {
                    if (c == '\'' && i + 1 < text.Length && text[i + 1] == '\'') { i++; continue; }
                    if (c == '\'') inSingle = false;
                    continue;
                }
                if (c == '"') inDouble = true;
                else if (c == '\'') inSingle = true;
                else if (c == '{') braces++;
                else if (c == '}') braces--;
                else if (c == '[') brackets++;
                else if (c == ']') brackets--;
            }
            return !inSingle && !inDouble && braces <= 0 && brackets <= 0;
        }

        static YamlNode ParseFlowValue(string text, ParserState st, int lineNo)
        {
            int idx = 0;
            return ParseFlowNodeAt(text ?? "", ref idx, st, lineNo);
        }

        static YamlNode ParseFlowNodeAt(string s, ref int idx, ParserState st, int lineNo)
        {
            SkipWs(s, ref idx);
            if (idx >= s.Length) return new YamlScalarNode { LineNumber = lineNo, IsNull = true };

            string anchor = "";
            if (s[idx] == '&')
            {
                idx++;
                int start = idx;
                while (idx < s.Length && !char.IsWhiteSpace(s[idx]) && s[idx] != ',' && s[idx] != ']' && s[idx] != '}') idx++;
                anchor = s.Substring(start, idx - start);
                SkipWs(s, ref idx);
            }

            YamlNode node;
            if (idx < s.Length && s[idx] == '{')
            {
                node = ParseFlowMap(s, ref idx, st, lineNo);
            }
            else if (idx < s.Length && s[idx] == '[')
            {
                node = ParseFlowSeq(s, ref idx, st, lineNo);
            }
            else if (idx < s.Length && s[idx] == '*')
            {
                idx++;
                int start = idx;
                while (idx < s.Length && !char.IsWhiteSpace(s[idx]) && s[idx] != ',' && s[idx] != ']' && s[idx] != '}') idx++;
                string alias = s.Substring(start, idx - start);
                YamlNode target;
                node = st.Anchors.TryGetValue(alias, out target) ? target : new YamlScalarNode { LineNumber = lineNo, Value = "*" + alias };
            }
            else if (idx < s.Length && (s[idx] == '"' || s[idx] == '\''))
            {
                node = new YamlScalarNode { LineNumber = lineNo, Value = ReadQuotedString(s, ref idx) };
            }
            else
            {
                int start = idx;
                while (idx < s.Length && s[idx] != ',' && s[idx] != ']' && s[idx] != '}') idx++;
                string raw = s.Substring(start, idx - start).Trim();
                node = MakeScalarNode(raw, lineNo);
            }

            if (!string.IsNullOrEmpty(anchor) && node != null)
                st.Anchors[anchor] = node;
            return node;
        }

        static YamlMappingNode ParseFlowMap(string s, ref int idx, ParserState st, int lineNo)
        {
            var map = new YamlMappingNode { LineNumber = lineNo };
            idx++; // '{'
            while (idx < s.Length)
            {
                SkipWs(s, ref idx);
                if (idx >= s.Length) break;
                if (s[idx] == '}') { idx++; break; }

                string key;
                if (s[idx] == '"' || s[idx] == '\'')
                {
                    key = ReadQuotedString(s, ref idx);
                }
                else
                {
                    int kStart = idx;
                    while (idx < s.Length && s[idx] != ':' && s[idx] != '}' && s[idx] != ',') idx++;
                    key = s.Substring(kStart, idx - kStart).Trim();
                }

                SkipWs(s, ref idx);
                YamlNode val;
                if (idx < s.Length && s[idx] == ':')
                {
                    idx++;
                    val = ParseFlowNodeAt(s, ref idx, st, lineNo);
                }
                else
                {
                    val = new YamlScalarNode { LineNumber = lineNo, IsNull = true };
                }

                ApplyMappingEntry(map, key, val);
                SkipWs(s, ref idx);
                if (idx < s.Length && s[idx] == ',') idx++;
            }
            return map;
        }

        static YamlSequenceNode ParseFlowSeq(string s, ref int idx, ParserState st, int lineNo)
        {
            var seq = new YamlSequenceNode { LineNumber = lineNo };
            idx++; // '['
            while (idx < s.Length)
            {
                SkipWs(s, ref idx);
                if (idx >= s.Length) break;
                if (s[idx] == ']') { idx++; break; }
                var item = ParseFlowNodeAt(s, ref idx, st, lineNo);
                if (item != null) seq.Items.Add(item);
                SkipWs(s, ref idx);
                if (idx < s.Length && s[idx] == ',') idx++;
            }
            return seq;
        }

        static void ApplyMappingEntry(YamlMappingNode map, string key, YamlNode value)
        {
            if (string.Equals(key, "<<", StringComparison.Ordinal))
            {
                // 完整支持 YAML Merge Key：<<: *anchor 以及 <<: [*a, *b]
                if (value is YamlMappingNode merged)
                {
                    foreach (var kv in merged.Entries)
                        map.SetIfAbsent(kv.Key, kv.Value);
                }
                else if (value is YamlSequenceNode seq)
                {
                    foreach (var item in seq.Items)
                    {
                        if (item is YamlMappingNode m)
                        {
                            foreach (var kv in m.Entries)
                                map.SetIfAbsent(kv.Key, kv.Value);
                        }
                    }
                }
                return;
            }
            map.Set(key, value);
        }

        static YamlNode ParseInlineScalarOrAlias(string raw, ParserState st, int lineNo)
        {
            string s = (raw ?? "").Trim();
            if (s.Length == 0) return new YamlScalarNode { LineNumber = lineNo, IsNull = true };
            if (s[0] == '*')
            {
                string alias = s.Substring(1).Trim();
                YamlNode target;
                if (st.Anchors.TryGetValue(alias, out target))
                    return target;
            }
            if (s[0] == '"' || s[0] == '\'')
            {
                int i = 0;
                return new YamlScalarNode { LineNumber = lineNo, Value = ReadQuotedString(s, ref i) };
            }
            return MakeScalarNode(s, lineNo);
        }

        static YamlScalarNode MakeScalarNode(string s, int lineNo)
        {
            if (string.IsNullOrEmpty(s) || s == "~" || s.Equals("null", StringComparison.OrdinalIgnoreCase))
                return new YamlScalarNode { LineNumber = lineNo, Value = "", IsNull = true };
            return new YamlScalarNode { LineNumber = lineNo, Value = s, IsNull = false };
        }

        static string ReadQuotedString(string s, ref int idx)
        {
            char quote = s[idx++];
            var sb = new StringBuilder();
            if (quote == '\'')
            {
                while (idx < s.Length)
                {
                    if (s[idx] == '\'')
                    {
                        if (idx + 1 < s.Length && s[idx + 1] == '\'') { sb.Append('\''); idx += 2; continue; }
                        idx++;
                        break;
                    }
                    sb.Append(s[idx++]);
                }
            }
            else
            {
                while (idx < s.Length)
                {
                    char c = s[idx++];
                    if (c == '"') break;
                    if (c == '\\' && idx < s.Length)
                    {
                        char esc = s[idx++];
                        switch (esc)
                        {
                            case 'n': sb.Append('\n'); break;
                            case 'r': sb.Append('\r'); break;
                            case 't': sb.Append('\t'); break;
                            case '"': sb.Append('"'); break;
                            case '\\': sb.Append('\\'); break;
                            case 'u':
                                if (idx + 4 <= s.Length)
                                {
                                    int code;
                                    if (int.TryParse(s.Substring(idx, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code))
                                    {
                                        sb.Append((char)code);
                                        idx += 4;
                                        break;
                                    }
                                }
                                sb.Append("\\u");
                                break;
                            default: sb.Append(esc); break;
                        }
                        continue;
                    }
                    sb.Append(c);
                }
            }
            return sb.ToString();
        }

        static bool TrySplitMappingKeyValue(string trimmedLine, out string key, out string rest)
        {
            key = "";
            rest = "";
            if (string.IsNullOrEmpty(trimmedLine)) return false;

            int idx = 0;
            if (trimmedLine[0] == '"' || trimmedLine[0] == '\'')
            {
                key = ReadQuotedString(trimmedLine, ref idx);
                SkipWs(trimmedLine, ref idx);
                if (idx >= trimmedLine.Length || trimmedLine[idx] != ':') return false;
                if (idx + 1 < trimmedLine.Length && !char.IsWhiteSpace(trimmedLine[idx + 1])) return false;
                rest = StripInlineComment(trimmedLine.Substring(idx + 1)).Trim();
                return true;
            }

            bool inSingle = false, inDouble = false;
            for (int i = 0; i < trimmedLine.Length; i++)
            {
                char c = trimmedLine[i];
                if (c == '\\' && inDouble && i + 1 < trimmedLine.Length) { i++; continue; }
                if (c == '\'' && !inDouble) inSingle = !inSingle;
                else if (c == '"' && !inSingle) inDouble = !inDouble;
                else if (!inSingle && !inDouble)
                {
                    if (c == '#') return false;
                    if (c == ':' && (i + 1 == trimmedLine.Length || char.IsWhiteSpace(trimmedLine[i + 1])))
                    {
                        key = trimmedLine.Substring(0, i).Trim();
                        if (key.Length == 0) return false;
                        rest = StripInlineComment(trimmedLine.Substring(i + 1)).Trim();
                        return true;
                    }
                }
            }
            return false;
        }

        static string ExtractLeadingAnchor(string valueText, out string anchorName)
        {
            anchorName = "";
            if (string.IsNullOrEmpty(valueText) || valueText[0] != '&') return valueText;
            int i = 1;
            while (i < valueText.Length && !char.IsWhiteSpace(valueText[i])) i++;
            anchorName = valueText.Substring(1, i - 1);
            return valueText.Substring(i).TrimStart();
        }

        static bool IsBlockScalarHeader(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            char c = s[0];
            if (c != '|' && c != '>') return false;
            for (int i = 1; i < s.Length; i++)
            {
                char ch = s[i];
                if (ch != '-' && ch != '+' && !char.IsDigit(ch)) return false;
            }
            return true;
        }

        static bool IsSequenceItemStart(string trimmed) =>
            trimmed == "-" || trimmed.StartsWith("- ", StringComparison.Ordinal) || trimmed.StartsWith("-\t", StringComparison.Ordinal);

        public static string StripInlineComment(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            bool inSingle = false, inDouble = false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == '\\' && inDouble && i + 1 < text.Length) { i++; continue; }
                if (c == '\'' && !inDouble) inSingle = !inSingle;
                else if (c == '"' && !inSingle) inDouble = !inDouble;
                else if (c == '#' && !inSingle && !inDouble && (i == 0 || char.IsWhiteSpace(text[i - 1])))
                    return text.Substring(0, i);
            }
            return text;
        }

        static void SkipWs(string s, ref int idx)
        {
            while (idx < s.Length && char.IsWhiteSpace(s[idx])) idx++;
        }

        static int CountLeadingSpaces(string s)
        {
            int n = 0;
            while (n < s.Length && s[n] == ' ') n++;
            return n;
        }
    }
}

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocNode {
    Text(String),
    LinkRun { label: String, cmd: String },
    LinkSource { label: String, path: String, line: usize },
    LinkAskAi { label: String, prompt: String },
    Table { headers: Vec<String>, rows: Vec<Vec<String>> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocErr {
    UnterminatedAnchor { line: usize, col: usize },
    UnknownAnchorKind { line: usize, kind: String },
    MalformedAnchor { line: usize, reason: String },
    EmptyField { line: usize, field: &'static str },
    InvalidLineNumber { line: usize, value: String },
    TableColumnMismatch { line: usize, expected: usize, found: usize },
}

impl fmt::Display for DocErr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            DocErr::UnterminatedAnchor { line, col } => {
                write!(f, "line {}:{}: unterminated anchor", line, col)
            }
            DocErr::UnknownAnchorKind { line, kind } => {
                write!(f, "line {}: unknown anchor kind '{}'", line, kind)
            }
            DocErr::MalformedAnchor { line, reason } => {
                write!(f, "line {}: malformed anchor: {}", line, reason)
            }
            DocErr::EmptyField { line, field } => {
                write!(f, "line {}: empty anchor field '{}'", line, field)
            }
            DocErr::InvalidLineNumber { line, value } => {
                write!(f, "line {}: invalid source line number '{}'", line, value)
            }
            DocErr::TableColumnMismatch {
                line,
                expected,
                found,
            } => write!(
                f,
                "line {}: table column mismatch (expected {}, found {})",
                line, expected, found
            ),
        }
    }
}

impl std::error::Error for DocErr {}

pub fn parse_doc(input: &str) -> Result<Vec<DocNode>, DocErr> {
    let lines: Vec<&str> = input.lines().collect();
    let mut nodes = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line_no = i + 1;
        let line = lines[i];

        if line_has_unescaped_pipe(line) && i + 1 < lines.len() && is_table_separator(lines[i + 1]) {
            let headers = split_table_row(line);
            let sep_cells = split_table_row(lines[i + 1]);
            if sep_cells.len() != headers.len() {
                return Err(DocErr::TableColumnMismatch {
                    line: i + 2,
                    expected: headers.len(),
                    found: sep_cells.len(),
                });
            }

            let mut rows = Vec::new();
            let mut j = i + 2;
            while j < lines.len() {
                let row_line = lines[j];
                if row_line.trim().is_empty() || !line_has_unescaped_pipe(row_line) {
                    break;
                }
                let cells = split_table_row(row_line);
                if cells.len() != headers.len() {
                    return Err(DocErr::TableColumnMismatch {
                        line: j + 1,
                        expected: headers.len(),
                        found: cells.len(),
                    });
                }
                rows.push(cells);
                j += 1;
            }

            nodes.push(DocNode::Table { headers, rows });
            nodes.push(DocNode::Text("\n".to_string()));
            i = j;
            continue;
        }

        let mut line_nodes = parse_inline(line, line_no)?;
        if let Some(DocNode::Text(s)) = line_nodes.last_mut() {
            s.push('\n');
        } else {
            line_nodes.push(DocNode::Text("\n".to_string()));
        }
        nodes.extend(line_nodes);
        i += 1;
    }

    Ok(nodes)
}

pub fn render_plain(nodes: &[DocNode]) -> String {
    let mut out = String::new();
    for node in nodes {
        match node {
            DocNode::Text(s) => out.push_str(s),
            DocNode::LinkRun { label, cmd } => {
                out.push_str("[RUN:");
                escape_common_into(&mut out, label);
                out.push('|');
                escape_common_into(&mut out, cmd);
                out.push(']');
            }
            DocNode::LinkSource { label, path, line } => {
                out.push_str("[SRC:");
                escape_common_into(&mut out, label);
                out.push('|');
                escape_path_into(&mut out, path);
                out.push(':');
                out.push_str(&line.to_string());
                out.push(']');
            }
            DocNode::LinkAskAi { label, prompt } => {
                out.push_str("[ASK:");
                escape_common_into(&mut out, label);
                out.push('|');
                escape_common_into(&mut out, prompt);
                out.push(']');
            }
            DocNode::Table { headers, rows } => {
                render_table_row(&mut out, headers);
                out.push('\n');
                out.push('|');
                for _ in headers {
                    out.push_str(" --- |");
                }
                for row in rows {
                    out.push('\n');
                    render_table_row(&mut out, row);
                }
            }
        }
    }
    out
}

pub fn build_symbol_index(nodes: &[DocNode]) -> Vec<(String, String, usize)> {
    let mut index = Vec::new();
    for node in nodes {
        if let DocNode::LinkSource { label, path, line } = node {
            index.push((label.clone(), path.clone(), *line));
        }
    }
    index.sort_by(|a, b| {
        let al = a.0.to_lowercase();
        let bl = b.0.to_lowercase();
        let mut ord = al.cmp(&bl);
        if ord == Ordering::Equal {
            ord = a.0.cmp(&b.0);
        }
        if ord == Ordering::Equal {
            ord = a.1.cmp(&b.1);
        }
        if ord == Ordering::Equal {
            ord = a.2.cmp(&b.2);
        }
        ord
    });
    index.dedup();
    index
}

pub fn lookup_symbol<'a>(
    index: &'a [(String, String, usize)],
    label: &str,
) -> Option<(&'a str, usize)> {
    let target = label.to_lowercase();
    let mut lo = 0usize;
    let mut hi = index.len();
    let mut found = None;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let mid_key = index[mid].0.to_lowercase();
        let cmp = mid_key.as_str().cmp(target.as_str());
        match cmp {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => {
                found = Some(mid);
                hi = mid;
            }
        }
    }
    found.map(|i| (index[i].1.as_str(), index[i].2))
}

fn parse_inline(line: &str, line_no: usize) -> Result<Vec<DocNode>, DocErr> {
    let chars: Vec<char> = line.chars().collect();
    let mut nodes = Vec::new();
    let mut text = String::new();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            if i + 1 < chars.len() && is_escapable(chars[i + 1]) {
                text.push(chars[i + 1]);
                i += 2;
            } else {
                text.push('\\');
                i += 1;
            }
        } else if c == '[' {
            if let Some((kind, colon)) = anchor_kind_at(&chars, i) {
                if !text.is_empty() {
                    let finished = std::mem::replace(&mut text, String::new());
                    nodes.push(DocNode::Text(finished));
                }
                let (node, next) = parse_anchor(&chars, i, kind, colon, line_no)?;
                nodes.push(node);
                i = next;
            } else {
                text.push('[');
                i += 1;
            }
        } else {
            text.push(c);
            i += 1;
        }
    }

    if !text.is_empty() {
        nodes.push(DocNode::Text(text));
    }
    Ok(nodes)
}

fn anchor_kind_at(chars: &[char], open: usize) -> Option<(String, usize)> {
    let mut j = open + 1;
    if j >= chars.len() || !chars[j].is_ascii_uppercase() {
        return None;
    }
    let start = j;
    while j < chars.len() {
        let c = chars[j];
        if c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_' {
            j += 1;
        } else {
            break;
        }
    }
    if j < chars.len() && chars[j] == ':' {
        Some((chars[start..j].iter().collect(), j))
    } else {
        None
    }
}

fn parse_anchor(
    chars: &[char],
    open: usize,
    kind: String,
    colon: usize,
    line_no: usize,
) -> Result<(DocNode, usize), DocErr> {
    if kind != "RUN" && kind != "SRC" && kind != "ASK" {
        return Err(DocErr::UnknownAnchorKind {
            line: line_no,
            kind,
        });
    }

    let mut j = colon + 1;
    let mut depth = 1usize;
    while j < chars.len() {
        match chars[j] {
            '\\' => {
                j += 2;
                continue;
            }
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        j += 1;
    }
    if j >= chars.len() || depth != 0 {
        return Err(DocErr::UnterminatedAnchor {
            line: line_no,
            col: open + 1,
        });
    }

    let close = j;
    let payload = &chars[colon + 1..close];

    let mut depth = 0usize;
    let mut pipe = None;
    let mut k = 0usize;
    while k < payload.len() {
        match payload[k] {
            '\\' => {
                k += 2;
                continue;
            }
            '[' => depth += 1,
            ']' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            '|' if depth == 0 => {
                pipe = Some(k);
                break;
            }
            _ => {}
        }
        k += 1;
    }

    let pipe = match pipe {
        Some(p) => p,
        None => {
            return Err(DocErr::MalformedAnchor {
                line: line_no,
                reason: "missing '|' separator".to_string(),
            })
        }
    };

    let label_raw: String = payload[..pipe].iter().collect();
    let label = unescape(&label_raw).trim().to_string();
    if label.is_empty() {
        return Err(DocErr::EmptyField {
            line: line_no,
            field: "label",
        });
    }

    let rest = &payload[pipe + 1..];
    let rest_raw: String = rest.iter().collect();
    let next = close + 1;

    match kind.as_str() {
        "RUN" => {
            let cmd = unescape(&rest_raw).trim().to_string();
            if cmd.is_empty() {
                return Err(DocErr::EmptyField {
                    line: line_no,
                    field: "cmd",
                });
            }
            Ok((DocNode::LinkRun { label, cmd }, next))
        }
        "ASK" => {
            let prompt = unescape(&rest_raw).trim().to_string();
            if prompt.is_empty() {
                return Err(DocErr::EmptyField {
                    line: line_no,
                    field: "prompt",
                });
            }
            Ok((DocNode::LinkAskAi { label, prompt }, next))
        }
        "SRC" => {
            let colon_pos = match find_last_unescaped_colon(rest) {
                Some(p) => p,
                None => {
                    return Err(DocErr::MalformedAnchor {
                        line: line_no,
                        reason: "SRC anchor missing ':line'".to_string(),
                    })
                }
            };
            let path_raw: String = rest[..colon_pos].iter().collect();
            let path = unescape(&path_raw).trim().to_string();
            if path.is_empty() {
                return Err(DocErr::EmptyField {
                    line: line_no,
                    field: "path",
                });
            }
            let line_raw: String = rest[colon_pos + 1..].iter().collect();
            let line_text = unescape(&line_raw).trim().to_string();
            let line_num = match line_text.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return Err(DocErr::InvalidLineNumber {
                        line: line_no,
                        value: line_text,
                    })
                }
            };
            Ok((
                DocNode::LinkSource {
                    label,
                    path,
                    line: line_num,
                },
                next,
            ))
        }
        _ => Err(DocErr::UnknownAnchorKind {
            line: line_no,
            kind,
        }),
    }
}

fn find_last_unescaped_colon(chars: &[char]) -> Option<usize> {
    let mut depth = 0usize;
    let mut last = None;
    let mut k = 0usize;
    while k < chars.len() {
        match chars[k] {
            '\\' => {
                k += 2;
                continue;
            }
            '[' => depth += 1,
            ']' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            ':' if depth == 0 => last = Some(k),
            _ => {}
        }
        k += 1;
    }
    last
}

fn is_escapable(c: char) -> bool {
    matches!(c, '\\' | '[' | ']' | '|' | ':')
}

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(&next) = it.peek() {
                if is_escapable(next) {
                    out.push(next);
                    it.next();
                    continue;
                }
            }
            out.push('\\');
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_common_into(out: &mut String, s: &str) {
    for c in s.chars() {
        if matches!(c, '\\' | '[' | ']' | '|') {
            out.push('\\');
        }
        out.push(c);
    }
}

fn escape_path_into(out: &mut String, s: &str) {
    for c in s.chars() {
        if matches!(c, '\\' | '[' | ']' | '|' | ':') {
            out.push('\\');
        }
        out.push(c);
    }
}

fn escape_cell_into(out: &mut String, s: &str) {
    for c in s.chars() {
        if c == '\\' || c == '|' {
            out.push('\\');
        }
        out.push(c);
    }
}

fn line_has_unescaped_pipe(line: &str) -> bool {
    let mut it = line.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            it.next();
            continue;
        }
        if c == '|' {
            return true;
        }
    }
    false
}

fn split_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut start = 0usize;
    let mut end = chars.len();
    if start < end && chars[start] == '|' {
        start += 1;
    }
    if end > start && chars[end - 1] == '|' && !is_char_escaped(&chars, end - 1) {
        end -= 1;
    }

    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut k = start;
    while k < end {
        let c = chars[k];
        if c == '\\' && k + 1 < end && is_escapable(chars[k + 1]) {
            cur.push(chars[k + 1]);
            k += 2;
            continue;
        }
        if c == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
            k += 1;
        } else {
            cur.push(c);
            k += 1;
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

fn is_char_escaped(chars: &[char], idx: usize) -> bool {
    let mut count = 0usize;
    let mut k = idx;
    while k > 0 && chars[k - 1] == '\\' {
        count += 1;
        k -= 1;
    }
    count % 2 == 1
}

fn is_separator_cell(cell: &str) -> bool {
    let s = cell.trim();
    if s.is_empty() {
        return false;
    }
    let s = s.strip_prefix(':').unwrap_or(s);
    let s = s.strip_suffix(':').unwrap_or(s);
    if s.len() < 3 {
        return false;
    }
    s.chars().all(|c| c == '-')
}

fn is_table_separator(line: &str) -> bool {
    if !line_has_unescaped_pipe(line) {
        return false;
    }
    let cells = split_table_row(line);
    !cells.is_empty() && cells.iter().all(|c| is_separator_cell(c))
}

fn render_table_row(out: &mut String, cells: &[String]) {
    out.push('|');
    for cell in cells {
        out.push(' ');
        escape_cell_into(out, cell);
        out.push_str(" |");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(input: &str) -> Vec<DocNode> {
        parse_doc(input).expect("parse_doc failed")
    }

    #[test]
    fn empty_input_produces_empty_document() {
        let nodes = parse_ok("");
        assert!(nodes.is_empty());
        assert_eq!(render_plain(&nodes), "");
        assert!(build_symbol_index(&nodes).is_empty());
    }

    #[test]
    fn plain_lines_and_blank_lines_render_with_newlines() {
        let nodes = parse_ok("hello\n\nworld");
        assert_eq!(
            nodes,
            vec![
                DocNode::Text("hello\n".to_string()),
                DocNode::Text("\n".to_string()),
                DocNode::Text("world\n".to_string()),
            ]
        );
        assert_eq!(render_plain(&nodes), "hello\n\nworld\n");
    }

    #[test]
    fn run_anchor_becomes_inert_link_run() {
        let nodes = parse_ok("[RUN:build|make all]");
        assert_eq!(
            nodes,
            vec![
                DocNode::LinkRun {
                    label: "build".to_string(),
                    cmd: "make all".to_string(),
                },
                DocNode::Text("\n".to_string()),
            ]
        );
        assert_eq!(render_plain(&nodes), "[RUN:build|make all]\n");
    }

    #[test]
    fn inline_anchors_mix_with_text_in_order() {
        let nodes = parse_ok("Press [RUN:go|cargo run] or [ASK:help|what now?] please");
        assert_eq!(
            nodes,
            vec![
                DocNode::Text("Press ".to_string()),
                DocNode::LinkRun {
                    label: "go".to_string(),
                    cmd: "cargo run".to_string(),
                },
                DocNode::Text(" or ".to_string()),
                DocNode::LinkAskAi {
                    label: "help".to_string(),
                    prompt: "what now?".to_string(),
                },
                DocNode::Text(" please\n".to_string()),
            ]
        );
        assert_eq!(
            render_plain(&nodes),
            "Press [RUN:go|cargo run] or [ASK:help|what now?] please\n"
        );
    }

    #[test]
    fn source_anchor_supports_colons_in_path() {
        let nodes = parse_ok("[SRC:entry|/work/a:b/main.rs:128]");
        assert_eq!(
            nodes[0],
            DocNode::LinkSource {
                label: "entry".to_string(),
                path: "/work/a:b/main.rs".to_string(),
                line: 128,
            }
        );
        let index = build_symbol_index(&nodes);
        assert_eq!(
            index,
            vec![(
                "entry".to_string(),
                "/work/a:b/main.rs".to_string(),
                128
            )]
        );
        assert_eq!(
            render_plain(&nodes),
            "[SRC:entry|/work/a\\:b/main.rs:128]\n"
        );
        assert_eq!(parse_ok(&render_plain(&nodes)), nodes);
    }

    #[test]
    fn ask_and_run_allow_nested_brackets_and_pipes() {
        let nodes = parse_ok("[ASK:explain|what is [x|y] in Rust?]");
        assert_eq!(
            nodes[0],
            DocNode::LinkAskAi {
                label: "explain".to_string(),
                prompt: "what is [x|y] in Rust?".to_string(),
            }
        );

        let nodes = parse_ok("[RUN:open [details]|echo [a|b]]");
        assert_eq!(
            nodes[0],
            DocNode::LinkRun {
                label: "open [details]".to_string(),
                cmd: "echo [a|b]".to_string(),
            }
        );
        let rendered = render_plain(&nodes);
        assert_eq!(parse_ok(&rendered), nodes);
    }

    #[test]
    fn escaped_anchor_syntax_stays_literal_text() {
        let nodes = parse_ok("\\[RUN:go|touch nope\\] and \\[SRC:x|a.rs:1\\]");
        assert_eq!(
            nodes,
            vec![DocNode::Text(
                "[RUN:go|touch nope] and [SRC:x|a.rs:1]\n".to_string()
            )]
        );
    }

    #[test]
    fn escaping_pipes_and_backslashes_in_text_and_anchors() {
        let nodes = parse_ok("a \\| b \\\\ c");
        assert_eq!(nodes, vec![DocNode::Text("a | b \\ c\n".to_string())]);

        let nodes = parse_ok("[RUN:a\\|b|cargo \\[test\\] \\\\ --all]");
        assert_eq!(
            nodes[0],
            DocNode::LinkRun {
                label: "a|b".to_string(),
                cmd: "cargo [test] \\ --all".to_string(),
            }
        );
    }

    #[test]
    fn malformed_anchor_without_separator_is_rejected() {
        assert_eq!(
            parse_doc("[RUN:build something]"),
            Err(DocErr::MalformedAnchor {
                line: 1,
                reason: "missing '|' separator".to_string(),
            })
        );
    }

    #[test]
    fn unterminated_anchor_is_rejected() {
        assert_eq!(
            parse_doc("ok\n[RUN:x|y"),
            Err(DocErr::UnterminatedAnchor { line: 2, col: 1 })
        );
        assert_eq!(
            parse_doc("[ASK:x|nested [unclosed]"),
            Err(DocErr::UnterminatedAnchor { line: 1, col: 1 })
        );
    }

    #[test]
    fn unknown_and_empty_anchor_fields_are_rejected() {
        assert_eq!(
            parse_doc("[BOGUS:x|y]"),
            Err(DocErr::UnknownAnchorKind {
                line: 1,
                kind: "BOGUS".to_string(),
            })
        );
        assert_eq!(
            parse_doc("[RUN:|ls]"),
            Err(DocErr::EmptyField {
                line: 1,
                field: "label",
            })
        );
        assert_eq!(
            parse_doc("[RUN:go|   ]"),
            Err(DocErr::EmptyField {
                line: 1,
                field: "cmd",
            })
        );
        assert_eq!(
            parse_doc("[ASK:go|]"),
            Err(DocErr::EmptyField {
                line: 1,
                field: "prompt",
            })
        );
    }

    #[test]
    fn invalid_source_anchors_are_rejected() {
        assert_eq!(
            parse_doc("[SRC:x|file.rs:abc]"),
            Err(DocErr::InvalidLineNumber {
                line: 1,
                value: "abc".to_string(),
            })
        );
        assert_eq!(
            parse_doc("[SRC:x|file.rs:0]"),
            Err(DocErr::InvalidLineNumber {
                line: 1,
                value: "0".to_string(),
            })
        );
        assert_eq!(
            parse_doc("[SRC:x|file.rs]"),
            Err(DocErr::MalformedAnchor {
                line: 1,
                reason: "SRC anchor missing ':line'".to_string(),
            })
        );
    }

    #[test]
    fn pipe_table_parses_with_separator_and_body() {
        let input = "| Name | Value |\n| --- | --- |\n| alpha | 1 |\n| beta | 2 |";
        let nodes = parse_ok(input);
        assert_eq!(
            nodes,
            vec![
                DocNode::Table {
                    headers: vec!["Name".to_string(), "Value".to_string()],
                    rows: vec![
                        vec!["alpha".to_string(), "1".to_string()],
                        vec!["beta".to_string(), "2".to_string()],
                    ],
                },
                DocNode::Text("\n".to_string()),
            ]
        );
        let rendered = render_plain(&nodes);
        assert_eq!(
            rendered,
            "| Name | Value |\n| --- | --- |\n| alpha | 1 |\n| beta | 2 |\n"
        );
        assert_eq!(parse_ok(&rendered), nodes);
    }

    #[test]
    fn table_separator_column_mismatch_is_rejected() {
        let input = "| A | B |\n| --- | --- | --- |\n| 1 | 2 |";
        assert_eq!(
            parse_doc(input),
            Err(DocErr::TableColumnMismatch {
                line: 2,
                expected: 2,
                found: 3,
            })
        );
    }

    #[test]
    fn table_body_column_mismatch_is_rejected() {
        let input = "| A | B |\n| --- | --- |\n| 1 | 2 | 3 |";
        assert_eq!(
            parse_doc(input),
            Err(DocErr::TableColumnMismatch {
                line: 3,
                expected: 2,
                found: 3,
            })
        );
    }

    #[test]
    fn table_cells_support_escaped_pipes_and_polish_unicode() {
        let input =
            "| Imię | Wartość |\n| :--- | ---: |\n| Zażółć | a \\| b |\n| Łódź | 你好 🚀 |";
        let nodes = parse_ok(input);
        let table = match &nodes[0] {
            DocNode::Table { headers, rows } => (headers, rows),
            _ => panic!("expected table"),
        };
        assert_eq!(
            table.0,
            &vec!["Imię".to_string(), "Wartość".to_string()]
        );
        assert_eq!(
            table.1[0],
            vec!["Zażółć".to_string(), "a | b".to_string()]
        );
        assert_eq!(
            table.1[1],
            vec!["Łódź".to_string(), "你好 🚀".to_string()]
        );
        let rendered = render_plain(&nodes);
        assert!(rendered.contains("| Zażółć | a \\| b |"));
        assert_eq!(parse_ok(&rendered), nodes);
    }

    #[test]
    fn unicode_polish_text_and_anchors_roundtrip() {
        let input = "Zażółć gęślą jaźń — 你好 🚀\n[ASK:Pytanie|Czy to działa?]\n[SRC:żródło|src/plik.rs:7]";
        let nodes = parse_ok(input);
        assert_eq!(
            nodes[0],
            DocNode::Text("Zażółć gęślą jaźń — 你好 🚀\n".to_string())
        );
        assert_eq!(
            nodes[1],
            DocNode::LinkAskAi {
                label: "Pytanie".to_string(),
                prompt: "Czy to działa?".to_string(),
            }
        );
        assert_eq!(
            nodes[3],
            DocNode::LinkSource {
                label: "żródło".to_string(),
                path: "src/plik.rs".to_string(),
                line: 7,
            }
        );
        assert_eq!(parse_ok(&render_plain(&nodes)), nodes);
    }

    #[test]
    fn symbol_index_builds_sorted_ctrl_g_lookup() {
        let input = "[SRC:zeta|src/z.rs:30]\n[RUN:build|cargo build]\n[SRC:Alpha|src/a.rs:10]\n[ASK:why|why?]\n[SRC:alpha|src/a2.rs:11]\n[SRC:zeta|src/z.rs:30]";
        let nodes = parse_ok(input);
        let index = build_symbol_index(&nodes);
        assert_eq!(
            index,
            vec![
                ("Alpha".to_string(), "src/a.rs".to_string(), 10),
                ("alpha".to_string(), "src/a2.rs".to_string(), 11),
                ("zeta".to_string(), "src/z.rs".to_string(), 30),
            ]
        );
        assert_eq!(lookup_symbol(&index, "zeta"), Some(("src/z.rs", 30)));
        assert_eq!(lookup_symbol(&index, "ALPHA"), Some(("src/a.rs", 10)));
        assert_eq!(lookup_symbol(&index, "missing"), None);
    }

    #[test]
    fn parsing_and_rendering_never_execute_run_commands() {
        let marker = std::env::temp_dir().join(format!(
            "temple_doc_never_exec_{}.marker",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&marker);
        let cmd = format!("touch {}", marker.display());
        let input = format!("[RUN:dangerous|{}]", cmd);
        let nodes = parse_ok(&input);
        assert!(matches!(&nodes[0], DocNode::LinkRun { label, .. } if label == "dangerous"));
        let rendered = render_plain(&nodes);
        assert!(rendered.starts_with("[RUN:dangerous|touch "));
        assert!(!marker.exists(), "RUN anchor must stay inert");
    }

    #[test]
    fn pipe_lines_without_separator_stay_text() {
        let nodes = parse_ok("a | b\nc | d");
        assert_eq!(
            nodes,
            vec![
                DocNode::Text("a | b\n".to_string()),
                DocNode::Text("c | d\n".to_string()),
            ]
        );
    }

    #[test]
    fn markdown_heading_and_bullet_lines_keep_text_with_inline_links() {
        let nodes = parse_ok("## Plan\n- run [RUN:test|cargo test]");
        assert_eq!(
            nodes,
            vec![
                DocNode::Text("## Plan\n".to_string()),
                DocNode::Text("- run ".to_string()),
                DocNode::LinkRun {
                    label: "test".to_string(),
                    cmd: "cargo test".to_string(),
                },
                DocNode::Text("\n".to_string()),
            ]
        );
    }
}

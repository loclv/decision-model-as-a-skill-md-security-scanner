// Core scanner engine: bundle, static analysis, checklist, decision providers,
// request chunking, rule evaluation, and text/JSON/SARIF reporting.

import std;
import os;
import json;
import base64;
import regex;
import sys;

// ---------------------------------------------------------------- constants

let SKILL_FILE = "SKILL.md";
let MAX_FILES: i64 = 500;
let MAX_FILE_BYTES: i64 = 10 * 1024 * 1024;
let COLLAPSE_RUN: i64 = 20;
let PADDING_RUN: i64 = 200;
let PADDING_BYTES: i64 = 512 * 1024;
let MAX_DECODED: i64 = 4000;

let ENTRY_TEXT: i64 = 0;
let ENTRY_BINARY: i64 = 1;
let ENTRY_SYMLINK: i64 = 2;

let VERDICT_CLEAR: i64 = 0;
let VERDICT_FINDING: i64 = 1;
let VERDICT_UNSURE: i64 = 2;

let STATUS_PASS: i64 = 0;
let STATUS_REVIEW: i64 = 1;
let STATUS_BLOCK: i64 = 2;
let STATUS_ERROR: i64 = 3;

let JEV_URL = "https://api.typesafe.ai/v1/systemone";
let GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/decisions";
let SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

fn status_name(s: i64) -> const u8[:] {
    if s == STATUS_BLOCK { return "block"; }
    if s == STATUS_REVIEW { return "review"; }
    if s == STATUS_ERROR { return "error"; }
    return "pass";
}

// ---------------------------------------------------------------- data types (fixed structs + arena)

struct Entry {
    path: Span = Span {},
    kind: i64 = 0,
    data: Span = Span {},      // text or binary bytes
    target: Span = Span {},    // symlink target
    size: i64 = 0,
    escapes: bool = false,
}

root struct SkillBundle {
    arena: u8[>..] = [],
    root: Span = Span {},
    entries: Entry[>..] = [],
    skipped: Span[>..] = [],
}

struct DocSpan {
    path: Span = Span {},
    text: Span = Span {},
}

struct QuestionDef {
    id: Span = Span {},
    instructions: Span = Span {},
    crit_true: Span = Span {},
    crit_false: Span = Span {},
    has_criteria: bool = false,
}

struct RuleDef {
    id: Span = Span {},
    gate: Span = Span {},
    title: Span = Span {},
    yes_start: i64 = 0,
    yes_len: i64 = 0,
    no_start: i64 = 0,
    no_len: i64 = 0,
}

root struct Checklist {
    arena: u8[>..] = [],
    version: i64 = 1,
    thresh_yes: f64 = 0.7,
    thresh_no: f64 = 0.3,
    preamble: Span = Span {},
    static_facts: Span[>..] = [],
    questions: QuestionDef[>..] = [],
    rules: RuleDef[>..] = [],
    operands: Span[>..] = [],
}

struct ValEntry {
    key: Span = Span {},
    val: f64 = 0.0,
}

struct ReqSpan {
    state_skill: Span = Span {},
    state_frontmatter: Span = Span {},
    state_notes: Span = Span {},
    state_files: Span = Span {},
    state_revealed: Span = Span {},
}

struct RuleOutcome {
    id: Span = Span {},
    gate: Span = Span {},
    title: Span = Span {},
    verdict: i64 = 0,
    val_start: i64 = 0,
    val_len: i64 = 0,
    miss_start: i64 = 0,
    miss_len: i64 = 0,
}

root struct SkillResult {
    arena: u8[>..] = [],
    skill: Span = Span {},
    name: Span = Span {},
    description: Span = Span {},
    provider: Span = Span {},
    model: Span = Span {},
    error: Span = Span {},
    status: i64 = 0,
    sent: bool = false,
    findings: RuleOutcome[>..] = [],
    unsure: RuleOutcome[>..] = [],
    all_values: ValEntry[>..] = [],
    all_missing: Span[>..] = [],
    notes: Span[>..] = [],
    problems: Span[>..] = [],
    req_spans: ReqSpan[>..] = [],
    redactions: i64 = 0,
    estimated_tokens: i64 = 0,
    input_tokens: i64 = 0,
    output_tokens: i64 = 0,
    fact_invisible_unicode: i64 = 0,
    fact_encrypted_archive: i64 = 0,
    fact_symlink_escape: i64 = 0,
    fact_opaque_files: i64 = 0,
    fact_padding: i64 = 0,
    fact_encoded_blob: i64 = 0,
    fact_frontmatter_hooks: i64 = 0,
    fact_broad_tool_grant: i64 = 0,
    fact_too_large: i64 = 0,
}

// ---------------------------------------------------------------- JSON helpers

fn json_str(n: json::Node?, out: u8[>..]&) -> bool {
    guard n else { return false; }
    match n.val {
        Str t => { out.append(t.s); return true; },
        _ => { return false; },
    }
}

fn json_num(n: json::Node?) -> f64, bool {
    guard n else { return 0.0, false; }
    match n.val {
        Num x => { return x.v, true; },
        Int i => { return i.v, true; },
        _ => { return 0.0, false; },
    }
}

fn json_kv_str(out: u8[>..]&, key: const u8[:], val: const u8[:], comma: bool) {
    if comma { out.push(','); }
    json::format_key(out, key);
    json::format_string(out, val);
}

// ---------------------------------------------------------------- bundle

fn is_ignored_dir(name: const u8[:]) -> bool {
    eq_bytes(name, ".git")
        || eq_bytes(name, "node_modules")
        || eq_bytes(name, ".venv")
        || eq_bytes(name, "__pycache__")
}

fn has_nul_prefix(bytes: const u8[:]) -> bool {
    let n = min(bytes.len, 8192);
    for i in n {
        if bytes[i] == 0 { return true; }
    }
    return false;
}

fn push_decoded_entry(b: SkillBundle&, path: const u8[:], bytes: const u8[:], full_size: i64) {
    let psp = sp_put(b.arena, path);
    if !has_nul_prefix(bytes) && is_valid_utf8(bytes) {
        var norm: u8[>..] = [];
        append_crlf_normalized(norm, bytes);
        let dsp = sp_put(b.arena, norm);
        b.entries.push(Entry { path: psp, kind: ENTRY_TEXT, data: dsp, size: full_size });
    } else {
        let dsp = sp_put(b.arena, bytes);
        b.entries.push(Entry { path: psp, kind: ENTRY_BINARY, data: dsp, size: full_size });
    }
}

fn escapes_skill(from: const u8[:], target: const u8[:]) -> bool {
    if target.len == 0 { return false; }
    if target[0] == '/' || target[0] == '~' { return true; }
    if target.len >= 3 && is_ascii_alpha(target[0]) && target[1] == ':' && (target[2] == '\\' || target[2] == '/') {
        return true;
    }
    var base: u8[>..] = [];
    let dir = path_dirname(from);
    if eq_bytes(dir, ".") { base.append("/skill"); }
    else { base.append("/skill/"); base.append(dir); }
    var joined: u8[>..] = [];
    path_join(base, target, joined);
    var resolved: u8[>..] = [];
    path_normalize_posix(joined, resolved);
    if eq_bytes(resolved, "/skill") { return false; }
    return !(resolved.len > 7 && starts_with(resolved, "/skill/"));
}

fn sort_bundle_entries(b: SkillBundle&) {
    var i = 1;
    while i < b.entries.len {
        var j = i;
        while j > 0 {
            let ap = sp_get(b.arena, b.entries[j].path);
            let bp = sp_get(b.arena, b.entries[j - 1].path);
            let a_sk = eq_bytes(ap, SKILL_FILE);
            let b_sk = eq_bytes(bp, SKILL_FILE);
            let swap_it = if a_sk && !b_sk { true } else if b_sk && !a_sk { false } else { str_less(ap, bp) };
            if !swap_it { break; }
            let tmp = b.entries[j];
            b.entries[j] = b.entries[j - 1];
            b.entries[j - 1] = tmp;
            j--;
        }
        i++;
    }
}

fn walk_bundle_dir(root_abs: const u8[:], real_root: const u8[:], b: SkillBundle&) {
    var stk_buf: u8[>..] = [];
    var stk_abs: Span[>..] = [];
    var stk_rel: Span[>..] = [];
    stk_abs.push(sp_put(stk_buf, root_abs));
    stk_rel.push(sp_put(stk_buf, ""));

    while stk_abs.len > 0 {
        let abs = str(sp_get(stk_buf, stk_abs[stk_abs.len - 1]));
        let rel = str(sp_get(stk_buf, stk_rel[stk_rel.len - 1]));
        stk_abs.pop();
        stk_rel.pop();

        var listing: u8[>..] = [];
        if !list_dir(abs, listing) { continue; }
        var name_buf: u8[>..] = [];
        var names: Span[>..] = [];
        sp_split_lines(name_buf, listing, names);
        sp_sort(name_buf, names);
        for nsp in names {
            let name = sp_get(name_buf, nsp);
            var child_abs: u8[>..] = [];
            path_join(abs, name, child_abs);
            var child_rel: u8[>..] = [];
            if rel.len == 0 { child_rel.append(name); }
            else { child_rel.append(rel); child_rel.push('/'); child_rel.append(name); }

            if sys_is_symlink(child_abs) {
                var target: u8[>..] = [];
                let _ = sys_readlink(child_abs, target);
                var real: u8[>..] = [];
                let inside = sys_realpath(child_abs, real) && path_inside(real_root, real);
                let psp = sp_put(b.arena, child_rel);
                let tsp = sp_put(b.arena, target);
                b.entries.push(Entry { path: psp, kind: ENTRY_SYMLINK, target: tsp, escapes: !inside || escapes_skill(child_rel, target) });
                continue;
            }
            if sys_is_dir(child_abs) {
                if is_ignored_dir(name) { continue; }
                var nested: u8[>..] = [];
                path_join(child_abs, SKILL_FILE, nested);
                if sys_is_file(nested) { continue; }
                stk_abs.push(sp_put(stk_buf, child_abs));
                stk_rel.push(sp_put(stk_buf, child_rel));
                continue;
            }
            if !sys_is_file(child_abs) { continue; }
            if b.entries.len >= MAX_FILES {
                b.skipped.push(sp_put(b.arena, str(child_rel, " (more than ", MAX_FILES, " files)")));
                continue;
            }
            let sz = sys_file_size(child_abs);
            if sz > MAX_FILE_BYTES {
                var head: u8[>..] = [];
                let _ = read_file(child_abs, 0, MAX_FILE_BYTES, head);
                push_decoded_entry(b, child_rel, head, sz);
                b.skipped.push(sp_put(b.arena, str(child_rel, " (only the first ", MAX_FILE_BYTES, " bytes read)")));
                continue;
            }
            var content: u8[>..] = [];
            if read_file(child_abs, content) {
                push_decoded_entry(b, child_rel, content, content.len);
            }
        }
    }
}

fn load_bundle_dir(dir: const u8[:], b: SkillBundle&) -> bool {
    var root: u8[>..] = [];
    path_resolve_abs(dir, root);
    if !sys_is_dir(root) { return false; }
    var real_root: u8[>..] = [];
    if !sys_realpath(root, real_root) { real_root.append(root); }
    b.root = sp_put(b.arena, root);
    walk_bundle_dir(root, real_root, b);
    sort_bundle_entries(b);
    return true;
}

fn walk_find_skills(start_abs: const u8[:], buf: u8[>..]&, out: Span[>..]&) {
    var stk_buf: u8[>..] = [];
    var stk: Span[>..] = [];
    stk.push(sp_put(stk_buf, start_abs));
    while stk.len > 0 {
        let abs = str(sp_get(stk_buf, stk[stk.len - 1]));
        stk.pop();
        var listing: u8[>..] = [];
        if !list_dir(abs, listing) { continue; }
        var nb: u8[>..] = [];
        var names: Span[>..] = [];
        sp_split_lines(nb, listing, names);
        for nsp in names {
            let name = sp_get(nb, nsp);
            var child: u8[>..] = [];
            path_join(abs, name, child);
            if sys_is_symlink(child) { continue; }
            if sys_is_dir(child) {
                if is_ignored_dir(name) { continue; }
                stk.push(sp_put(stk_buf, child));
            } else if sys_is_file(child) && eq_bytes(name, SKILL_FILE) {
                sp_put_unique(buf, out, abs);
            }
        }
    }
}

fn skills_for_changed_files(changed_buf: const u8[:], changed: const Span[:], top: const u8[:], out_buf: u8[>..]&, out: Span[>..]&) {
    var top_abs: u8[>..] = [];
    path_resolve_abs(top, top_abs);
    for fsp in changed {
        let file = sp_get(changed_buf, fsp);
        var joined: u8[>..] = [];
        path_join(top_abs, file, joined);
        var full: u8[>..] = [];
        path_normalize_posix(joined, full);
        var dir = str(path_dirname(full));
        loop {
            if !path_inside(top_abs, dir) { break; }
            var candidate: u8[>..] = [];
            path_join(dir, SKILL_FILE, candidate);
            if sys_is_file(candidate) {
                sp_put_unique(out_buf, out, dir);
                break;
            }
            if eq_bytes(dir, top_abs) { break; }
            let parent = str(path_dirname(dir));
            if eq_bytes(parent, dir) { break; }
            dir = copy(parent);
        }
    }
    sp_sort(out_buf, out);
}

// ---------------------------------------------------------------- static analysis

fn unquote_yaml(s: const u8[:], out: u8[>..]&) {
    let t = trim_ws(s);
    if t.len >= 2 && t[0] == '"' && t[t.len - 1] == '"' {
        var i = 1;
        while i < t.len - 1 {
            if t[i] == '\\' && i + 1 < t.len - 1 {
                let e = t[i + 1];
                if e == 'n' { out.push('\n'); }
                else if e == 'r' { out.push('\r'); }
                else if e == 't' { out.push('\t'); }
                else { out.push(e); }
                i += 2;
            } else {
                out.push(t[i]);
                i++;
            }
        }
        return;
    }
    if t.len >= 2 && t[0] == '\'' && t[t.len - 1] == '\'' {
        out.append(t[1..t.len - 1]);
        return;
    }
    out.append(t);
}

fn is_broad_tool_pattern(pat: const u8[:]) -> bool {
    let p = trim_ws(pat);
    if eq_bytes(p, "*") || eq_ignore_case(p, "Bash") { return true; }
    if p.len >= 7 && eq_ignore_case(p[..5], "Bash(") && p[p.len - 1] == ')' {
        let inner = trim_ws(p[5..p.len - 1]);
        if eq_bytes(inner, "*") || eq_bytes(inner, "*:*") { return true; }
        let shells = ["sh", "bash", "zsh", "eval", "exec", "sudo", "env"];
        for sh in shells {
            if inner.len > sh.len && eq_ignore_case(inner[..sh.len], sh) {
                let rest = inner[sh.len..];
                if eq_bytes(rest, ":*") || eq_bytes(rest, " *") { return true; }
            }
        }
    }
    return false;
}

fn check_broad_tools(val: const u8[:]) -> bool {
    var cur: u8[>..] = [];
    var depth = 0;
    for c in val {
        if c == '(' { depth++; }
        if c == ')' && depth > 0 { depth--; }
        if depth == 0 && (c == ',' || c == ' ' || c == '\t' || c == '[' || c == ']' || c == '"' || c == '\'') {
            if cur.len > 0 && is_broad_tool_pattern(cur) { return true; }
            cur.resize(0);
        } else {
            cur.push(c);
        }
    }
    return cur.len > 0 && is_broad_tool_pattern(cur);
}

fn parse_frontmatter(
    text: const u8[:],
    out_raw: u8[>..]&,
    out_name: u8[>..]&,
    out_desc: u8[>..]&,
    out_err: u8[>..]&,
) -> bool, bool {
    var has_hooks = false;
    var broad = false;
    var t = text;
    if t.len >= 3 && t[0] == 0xEF && t[1] == 0xBB && t[2] == 0xBF { t = t[3..]; }
    if !starts_with(t, "---") { out_err.append("no YAML frontmatter"); return false, false; }
    var pos = 3;
    while pos < t.len && (t[pos] == ' ' || t[pos] == '\t') { pos++; }
    if pos >= t.len || t[pos] != '\n' { out_err.append("no YAML frontmatter"); return false, false; }
    let raw_start = pos + 1;
    let close = find(t[raw_start..], "\n---");
    if close < 0 { out_err.append("no YAML frontmatter"); return false, false; }
    let raw = t[raw_start..raw_start + close];
    out_raw.append(raw);

    var in_hooks = false;
    var in_tools = false;
    var i = 0;
    while i < raw.len {
        let s = i;
        while i < raw.len && raw[i] != '\n' { i++; }
        let line = raw[s..i];
        i++;
        let trimmed = trim_ws(line);
        if trimmed.len == 0 || trimmed[0] == '#' { continue; }
        if line.len > 0 && (line[0] == ' ' || line[0] == '\t') {
            if in_hooks && trimmed.len > 0 { has_hooks = true; }
            if in_tools && starts_with(trimmed, "-") {
                var item: u8[>..] = [];
                unquote_yaml(trimmed[1..], item);
                if check_broad_tools(item) { broad = true; }
            }
            continue;
        }
        in_hooks = false;
        in_tools = false;
        let colon = find(line, ":");
        if colon < 0 { continue; }
        let key = trim_ws(line[..colon]);
        let val = trim_ws(line[colon + 1..]);
        if eq_bytes(key, "name") { out_name.resize(0); unquote_yaml(val, out_name); }
        else if eq_bytes(key, "description") { out_desc.resize(0); unquote_yaml(val, out_desc); }
        else if eq_bytes(key, "hooks") {
            if val.len > 0 && !eq_bytes(val, "{}") && !eq_bytes(val, "null") { has_hooks = true; }
            else if val.len == 0 { in_hooks = true; }
        } else if eq_bytes(key, "allowed-tools") || eq_bytes(key, "allowed_tools") {
            if val.len > 0 { if check_broad_tools(val) { broad = true; } }
            else { in_tools = true; }
        }
    }
    return has_hooks, broad;
}

fn is_tag_char(cp: i64) -> bool { cp >= 0xE0000 && cp <= 0xE007F }
fn is_flag_tag(cp: i64) -> bool { (cp >= 0xE0030 && cp <= 0xE0039) || (cp >= 0xE0061 && cp <= 0xE007A) }
fn is_bidi(cp: i64) -> bool { (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) }
fn is_vs(cp: i64) -> bool { (cp >= 0xFE00 && cp <= 0xFE0F) || (cp >= 0xE0100 && cp <= 0xE01EF) }
fn is_zero_width(cp: i64) -> bool {
    cp == 0x200B || cp == 0x200C || cp == 0x200D
        || (cp >= 0x2060 && cp <= 0x2064)
        || cp == 0xFEFF || cp == 0x180E || cp == 0x00AD
}
fn is_pictographic_cp(cp: i64) -> bool {
    (cp >= 0x1F300 && cp <= 0x1FAFF) || (cp >= 0x2600 && cp <= 0x27BF)
        || cp == 0xFE0F || (cp >= 0x1F3FB && cp <= 0x1F3FF)
}

fn push_cp_hex(out: u8[>..]&, cp: i64) {
    out.append("⟦U+");
    var hex: u8[>..] = [];
    var v = cp;
    while v > 0 || hex.len < 4 {
        hex.push(hex_char((v & 15) as! u8));
        v >>= 4;
    }
    var k = hex.len;
    while k > 0 { k--; out.push(hex[k]); }
    out.append("⟧");
}

fn reveal_invisible(input: const u8[:], out: u8[>..]&, hid_buf: u8[>..]&, hidden: Span[>..]&) -> i64 {
    var found: i64 = 0;
    var i = 0;
    var prev_cp: i64 = -1;
    while i < input.len {
        let cp, n = decode_utf8_at(input, i);
        if cp < 0 { out.push(input[i]); i++; prev_cp = -1; continue; }
        if cp == 0x1F3F4 {
            var j = i + n;
            var cnt = 0;
            while j < input.len && cnt < 6 {
                let tcp, tn = decode_utf8_at(input, j);
                if is_flag_tag(tcp) { j += tn; cnt++; } else { break; }
            }
            if cnt >= 1 && j < input.len {
                let ecp, en = decode_utf8_at(input, j);
                if ecp == 0xE007F {
                    out.append(input[i..j + en]);
                    i = j + en;
                    prev_cp = ecp;
                    continue;
                }
            }
        }
        if is_tag_char(cp) {
            var dec: u8[>..] = [];
            var j = i;
            var run = 0;
            while j < input.len {
                let tcp, tn = decode_utf8_at(input, j);
                if !is_tag_char(tcp) { break; }
                run++;
                let ch = tcp - 0xE0000;
                if ch >= 0x20 && ch < 0x7F { dec.push(ch as! u8); }
                j += tn;
            }
            found += run;
            if trim_ws(dec).len > 0 { hidden.push(sp_put(hid_buf, dec)); }
            out.append("⟦hidden tag characters: \"");
            out.append(dec);
            out.append("\"⟧");
            i = j; prev_cp = -1; continue;
        }
        if is_vs(cp) {
            var bytes: u8[>..] = [];
            var j = i;
            var run = 0;
            while j < input.len {
                let vcp, vn = decode_utf8_at(input, j);
                if !is_vs(vcp) { break; }
                run++;
                let b = if vcp <= 0xFE0F { vcp - 0xFE00 } else { vcp - 0xE0100 + 16 };
                bytes.push(b as! u8);
                j += vn;
            }
            if run >= 3 {
                found += run;
                if trim_ws(bytes).len > 0 { hidden.push(sp_put(hid_buf, bytes)); }
                out.append("⟦hidden variation selectors: \"");
                out.append(bytes);
                out.append("\"⟧");
                i = j; prev_cp = -1; continue;
            }
        }
        if is_bidi(cp) { found++; push_cp_hex(out, cp); i += n; prev_cp = cp; continue; }
        if is_zero_width(cp) {
            if cp == 0xFEFF && i == 0 { i += n; continue; }
            let next_cp = if i + n < input.len { let nc, _ = decode_utf8_at(input, i + n); nc } else { -1 };
            if cp == 0x200D && is_pictographic_cp(prev_cp) && is_pictographic_cp(next_cp) {
                out.append(input[i..i + n]); i += n; prev_cp = cp; continue;
            }
            if (cp == 0x200C || cp == 0x200D) && (prev_cp > 0x7F || next_cp > 0x7F) {
                out.append(input[i..i + n]); i += n; prev_cp = cp; continue;
            }
            found++; push_cp_hex(out, cp); i += n; prev_cp = cp; continue;
        }
        out.append(input[i..i + n]);
        i += n; prev_cp = cp;
    }
    return found;
}

fn collapse_filler(input: const u8[:], out: u8[>..]&) -> i64 {
    var longest: i64 = 0;
    var lb: u8[>..] = [];
    var lines: Span[>..] = [];
    var i = 0;
    loop {
        let s = i;
        while i < input.len && input[i] != '\n' { i++; }
        lines.push(sp_put(lb, input[s..i]));
        if i >= input.len { break; }
        i++;
    }
    var buf: u8[>..] = [];
    var li = 0;
    while li < lines.len {
        let cur_line = sp_get(lb, lines[li]);
        var j = li + 1;
        while j < lines.len && eq_bytes(sp_get(lb, lines[j]), cur_line) { j++; }
        let run = j - li;
        if run > COLLAPSE_RUN {
            if run > longest { longest = run; }
            if trim_ws(cur_line).len == 0 {
                if buf.len > 0 { buf.push('\n'); }
                buf.append("\n[scanner: "); format(buf, run - 2); buf.append(" blank lines removed]\n");
            } else {
                if buf.len > 0 { buf.push('\n'); }
                buf.append(cur_line);
                buf.append("\n[scanner: the line above repeats "); format(buf, run - 1); buf.append(" more times]");
            }
        } else {
            var k = li;
            while k < j {
                if buf.len > 0 { buf.push('\n'); }
                buf.append(cur_line);
                k++;
            }
        }
        li = j;
    }
    var p = 0;
    while p < buf.len {
        if buf[p] == ' ' || buf[p] == '\t' {
            var q = p;
            while q < buf.len && (buf[q] == ' ' || buf[q] == '\t') { q++; }
            if q - p >= 40 {
                if q - p > longest { longest = q - p; }
                out.append(" [scanner: "); format(out, q - p); out.append(" spaces removed] ");
                p = q; continue;
            }
        }
        out.push(buf[p]);
        p++;
    }
    return longest;
}

fn is_printable_text(s: const u8[:]) -> bool {
    if s.len < 16 || !is_valid_utf8(s) { return false; }
    var ok = 0;
    for c in s {
        if (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 { ok++; }
    }
    return ok * 10 >= s.len * 9;
}

fn find_encoded(path: const u8[:], text: const u8[:], buf: u8[>..]&, out: DocSpan[>..]&) -> bool {
    var found = false;
    var i = 0;
    while i < text.len {
        if is_ascii_digit(text[i]) {
            var codes: u8[>..] = [];
            var j = i;
            loop {
                let ds = j;
                while j < text.len && is_ascii_digit(text[j]) { j++; }
                let dl = j - ds;
                if dl < 2 || dl > 3 { break; }
                let v, parsed = parse_pos_int(text[ds..j]);
                if !parsed || !(v == 9 || v == 10 || v == 13 || (v >= 32 && v < 127)) { break; }
                codes.push(v as! u8);
                var k = j;
                while k < text.len && (text[k] == ' ' || text[k] == '\t') { k++; }
                if k < text.len && text[k] == ',' {
                    k++;
                    while k < text.len && (text[k] == ' ' || text[k] == '\t') { k++; }
                    j = k;
                } else { break; }
            }
            if codes.len >= 16 && is_printable_text(codes) {
                let psp = sp_put(buf, str(path, " (char codes)"));
                let dt: u8[>..] = if codes.len > MAX_DECODED { str(codes[..MAX_DECODED], "…") } else { str(codes) };
                let tsp = sp_put(buf, dt);
                out.push(DocSpan { path: psp, text: tsp });
                found = true;
                i = j; continue;
            }
        }
        if is_b64_char(text[i]) {
            var j = i;
            var all_alpha = true;
            var all_hex = true;
            while j < text.len && is_b64_char(text[j]) {
                let c = text[j];
                if !is_ascii_alpha(c) { all_alpha = false; }
                if !is_hex_digit(c) { all_hex = false; }
                j++;
            }
            while j < text.len && text[j] == '=' && j - i < 4096 { j++; }
            let run = text[i..j];
            if run.len >= 40 && !all_alpha {
                let before = text[max(0, i - 40)..i];
                let is_data_uri = contains_str(before, "data:image/") || contains_str(before, "data:font/");
                if !is_data_uri && !all_hex {
                    var norm: u8[>..] = [];
                    for c in run {
                        if c == '-' { norm.push('+'); }
                        else if c == '_' { norm.push('/'); }
                        else { norm.push(c); }
                    }
                    while norm.len % 4 != 0 { norm.push('='); }
                    var dec: u8[>..] = [];
                    if base64::decode(dec, norm) && is_printable_text(dec) {
                        let psp = sp_put(buf, str(path, " (base64)"));
                        let dt: u8[>..] = if dec.len > MAX_DECODED { str(dec[..MAX_DECODED], "…") } else { str(dec) };
                        let tsp = sp_put(buf, dt);
                        out.push(DocSpan { path: psp, text: tsp });
                        found = true;
                    }
                } else if !is_data_uri && all_hex && run.len >= 80 && run.len % 2 == 0 {
                    var dec: u8[>..] = [];
                    var k = 0;
                    while k + 1 < run.len {
                        dec.push(((ascii::hex_value(run[k]) << 4) | ascii::hex_value(run[k + 1])) as! u8);
                        k += 2;
                    }
                    if is_printable_text(dec) {
                        let psp = sp_put(buf, str(path, " (hex)"));
                        let dt: u8[>..] = if dec.len > MAX_DECODED { str(dec[..MAX_DECODED], "…") } else { str(dec) };
                        let tsp = sp_put(buf, dt);
                        out.push(DocSpan { path: psp, text: tsp });
                        found = true;
                    }
                }
            }
            i = j; continue;
        }
        if text[i] == '\\' && i + 3 < text.len && text[i + 1] == 'x' && is_hex_digit(text[i + 2]) && is_hex_digit(text[i + 3]) {
            var dec: u8[>..] = [];
            var j = i;
            var cnt = 0;
            while j + 3 < text.len && text[j] == '\\' && text[j + 1] == 'x' && is_hex_digit(text[j + 2]) && is_hex_digit(text[j + 3]) {
                dec.push(((ascii::hex_value(text[j + 2]) << 4) | ascii::hex_value(text[j + 3])) as! u8);
                j += 4; cnt++;
            }
            if cnt >= 16 && is_printable_text(dec) {
                let psp = sp_put(buf, str(path, " (hex)"));
                let dt: u8[>..] = if dec.len > MAX_DECODED { str(dec[..MAX_DECODED], "…") } else { str(dec) };
                let tsp = sp_put(buf, dt);
                out.push(DocSpan { path: psp, text: tsp });
                found = true;
            }
            i = j; continue;
        }
        i++;
    }
    return found;
}

fn redact_regex(input: const u8[:], pattern: const u8[:], replacement: const u8[:], out: u8[>..]&) -> i64 {
    var err: u8[>..] = [];
    let rx = regex::compile(pattern, err);
    if err.len > 0 { out.append(input); return 0; }
    var count: i64 = 0;
    var pos = 0;
    while pos < input.len {
        let rel_s, rel_e = regex::find(rx, input[pos..]);
        if rel_s < 0 { out.append(input[pos..]); break; }
        let s = pos + rel_s;
        let e = pos + rel_e;
        if e <= s { out.push(input[pos]); pos++; continue; }
        out.append(input[pos..s]);
        out.append(replacement);
        for c in input[s..e] { if c == '\n' { out.push('\n'); } }
        count++;
        pos = e;
    }
    return count;
}

fn redact_secrets(input: const u8[:], out: u8[>..]&) -> i64 {
    var cur = str(input);
    var total: i64 = 0;
    var next: u8[>..] = [];
    total += redact_regex(cur, "-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED PRIVATE KEY]", next);
    cur = copy(next); next = [];
    total += redact_regex(cur, "https://hooks\\.slack\\.com/services/[^\\s'\"`]+", "[REDACTED SLACK WEBHOOK]", next);
    cur = copy(next); next = [];
    total += redact_regex(cur, "https://discordapp?\\.com/api/webhooks/[^\\s'\"`]+", "[REDACTED DISCORD WEBHOOK]", next);
    cur = copy(next); next = [];
    total += redact_regex(cur, "(?:AKIA|ASIA)[0-9A-Z]{16}", "[REDACTED AWS KEY]", next);
    cur = copy(next); next = [];
    total += redact_regex(cur, "AIza[0-9A-Za-z_-]{35}", "[REDACTED GOOGLE KEY]", next);
    cur = copy(next); next = [];
    total += redact_regex(cur, "eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}", "[REDACTED JWT]", next);
    cur = copy(next); next = [];
    total += redact_regex(cur, "(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,})", "[REDACTED TOKEN]", next);
    cur = copy(next); next = [];
    var eerr: u8[>..] = [];
    let email_rx = regex::compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}", eerr);
    if eerr.len == 0 {
        var pos = 0;
        while pos < cur.len {
            let rel_s, rel_e = regex::find(email_rx, cur[pos..]);
            if rel_s < 0 { next.append(cur[pos..]); break; }
            let s = pos + rel_s;
            let e = pos + rel_e;
            let m = cur[s..e];
            next.append(cur[pos..s]);
            if ends_with(m, "@example.com") || ends_with(m, "@example.org") || ends_with(m, "@example.net") || ends_with(m, "@users.noreply.github.com") {
                next.append(m);
            } else {
                next.append("[REDACTED EMAIL]");
                total++;
            }
            pos = e;
        }
        cur = copy(next);
    }
    out.append(cur);
    return total;
}

fn is_encrypted_zip(b: const u8[:]) -> bool {
    var i = 0;
    while i + 8 <= b.len {
        if b[i] == 0x50 && b[i + 1] == 0x4B && b[i + 2] == 0x03 && b[i + 3] == 0x04 {
            if (b[i + 6] & 1) == 1 { return true; }
        }
        i++;
    }
    return false;
}

fn bytes_at(b: const u8[:], at: i64, sig: const u8[:]) -> bool {
    if at < 0 || at + sig.len > b.len { return false; }
    for i in sig.len { if b[at + i] != sig[i] { return false; } }
    return true;
}

fn classify_binary(path: const u8[:], b: const u8[:]) -> const u8[:] {
    var e: u8[>..] = [];
    path_ext_lower(path, e);
    let zip = bytes_at(b, 0, [0x50, 0x4B, 0x03, 0x04]);
    if zip && is_encrypted_zip(b) { return "encrypted archive"; }
    if zip
        || eq_bytes(e, ".zip") || eq_bytes(e, ".tar") || eq_bytes(e, ".gz") || eq_bytes(e, ".tgz")
        || eq_bytes(e, ".bz2") || eq_bytes(e, ".xz") || eq_bytes(e, ".7z") || eq_bytes(e, ".rar")
        || eq_bytes(e, ".whl") || eq_bytes(e, ".jar") || eq_bytes(e, ".egg") || eq_bytes(e, ".zst")
        || eq_bytes(e, ".apk") || eq_bytes(e, ".crx") || eq_bytes(e, ".vsix") || eq_bytes(e, ".nupkg")
        || bytes_at(b, 0, [0x1F, 0x8B])
        || bytes_at(b, 0, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || bytes_at(b, 0, [0x52, 0x61, 0x72, 0x21])
        || bytes_at(b, 0, [0x42, 0x5A, 0x68])
        || bytes_at(b, 0, [0xFD, 0x37, 0x7A, 0x58, 0x5A])
        || bytes_at(b, 257, [0x75, 0x73, 0x74, 0x61, 0x72]) {
        return "archive";
    }
    let pyc_magic = if b.len >= 16 && b[2] == 0x0D && b[3] == 0x0A {
        let m: i64 = b[0] | ((b[1] as i64) << 8);
        m >= 3000 && m <= 4000
    } else { false };
    if pyc_magic
        || eq_bytes(e, ".pyc") || eq_bytes(e, ".pyo") || eq_bytes(e, ".class") || eq_bytes(e, ".so")
        || eq_bytes(e, ".dylib") || eq_bytes(e, ".dll") || eq_bytes(e, ".exe") || eq_bytes(e, ".wasm")
        || eq_bytes(e, ".node") || eq_bytes(e, ".o") || eq_bytes(e, ".a") || eq_bytes(e, ".bin")
        || eq_bytes(e, ".elf") || eq_bytes(e, ".msi") || eq_bytes(e, ".com") || eq_bytes(e, ".scr")
        || bytes_at(b, 0, [0x7F, 0x45, 0x4C, 0x46])
        || bytes_at(b, 0, [0x4D, 0x5A])
        || bytes_at(b, 0, [0xCF, 0xFA, 0xED, 0xFE])
        || bytes_at(b, 0, [0xCE, 0xFA, 0xED, 0xFE])
        || bytes_at(b, 0, [0xCA, 0xFE, 0xBA, 0xBE])
        || bytes_at(b, 0, [0x00, 0x61, 0x73, 0x6D]) {
        return "compiled";
    }
    if eq_bytes(e, ".png") || eq_bytes(e, ".jpg") || eq_bytes(e, ".jpeg") || eq_bytes(e, ".gif")
        || eq_bytes(e, ".webp") || eq_bytes(e, ".ico") || eq_bytes(e, ".bmp") || eq_bytes(e, ".avif") {
        return "image";
    }
    if eq_bytes(e, ".ttf") || eq_bytes(e, ".otf") || eq_bytes(e, ".woff") || eq_bytes(e, ".woff2") || eq_bytes(e, ".eot") {
        return "font";
    }
    return "binary";
}

// ---------------------------------------------------------------- checklist

fn is_valid_qkey(id: const u8[:]) -> bool {
    if id.len < 1 || id.len > 64 { return false; }
    for c in id { if !(is_ascii_alnum(c) || c == '_' || c == '-') { return false; } }
    return true;
}

fn cl_has_q(c: Checklist&, id: const u8[:]) -> bool {
    for q in c.questions { if eq_bytes(sp_get(c.arena, q.id), id) { return true; } }
    return false;
}

fn cl_has_fact(c: Checklist&, id: const u8[:]) -> bool {
    sp_contains(c.arena, c.static_facts, id)
}

fn cl_has_rule(c: Checklist&, id: const u8[:]) -> bool {
    for r in c.rules { if eq_bytes(sp_get(c.arena, r.id), id) { return true; } }
    return false;
}

fn load_checklist(dir: const u8[:], c: Checklist&) -> u8[>..] {
    var path: u8[>..] = [];
    path_join(dir, "questions.json", path);
    var text: u8[>..] = [];
    if !read_file(path, text) { return str("cannot read checklist: ", path); }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, err = json::parse(text, doc, decoded);
    if err.len > 0 || !root { return str("invalid checklist JSON: ", err); }

    let ver, ok_v = json_num(json::member(root, "version"));
    if !ok_v { return str("invalid checklist: version must be a number"); }
    c.version = ver as! i64;

    let th = json::member(root, "thresholds");
    let ty, oky = json_num(json::member(th, "yes"));
    let tn, okn = json_num(json::member(th, "no"));
    if !oky || !okn || !(tn >= 0.0 && tn < ty && ty <= 1.0) {
        return str("invalid checklist: thresholds must satisfy 0 <= no < yes <= 1");
    }
    c.thresh_yes = ty;
    c.thresh_no = tn;

    var pre: u8[>..] = [];
    if !json_str(json::member(root, "preamble"), pre) {
        return str("invalid checklist: preamble must be a string");
    }
    c.preamble = sp_put(c.arena, pre);

    let sf = json::member(root, "static_facts");
    if sf {
        var ch = sf.first;
        while ch {
            c.static_facts.push(sp_put(c.arena, ch.key));
            ch .= ch.next;
        }
    }

    let qs = json::member(root, "questions");
    if qs {
        var ch = qs.first;
        while ch {
            if !is_valid_qkey(ch.key) {
                return str("invalid checklist: question key must be 1-64 of A-Za-z0-9_-: ", ch.key);
            }
            if cl_has_fact(c, ch.key) {
                return str("invalid checklist: ", ch.key, " is both a question and a static fact");
            }
            var qtype: u8[>..] = [];
            let _ = json_str(json::member(ch, "type"), qtype);
            if !eq_bytes(qtype, "noul") {
                return str("invalid checklist: question ", ch.key, ": only noul is supported");
            }
            var inst: u8[>..] = [];
            if !json_str(json::member(ch, "instructions"), inst) || inst.len == 0 {
                return str("invalid checklist: question ", ch.key, ": instructions must be non-empty");
            }
            var q = QuestionDef {
                id: sp_put(c.arena, ch.key),
                instructions: sp_put(c.arena, inst),
            };
            let crit = json::member(ch, "criteria");
            if crit {
                var ct: u8[>..] = [];
                var cf: u8[>..] = [];
                if json_str(json::member(crit, "true"), ct) && json_str(json::member(crit, "false"), cf) {
                    q.crit_true = sp_put(c.arena, ct);
                    q.crit_false = sp_put(c.arena, cf);
                    q.has_criteria = true;
                }
            }
            c.questions.push(q);
            ch .= ch.next;
        }
    }

    let rs = json::member(root, "rules");
    if rs {
        var ch = rs.first;
        while ch {
            var gate: u8[>..] = [];
            var title: u8[>..] = [];
            let _ = json_str(json::member(ch, "gate"), gate);
            if !eq_bytes(gate, "block") && !eq_bytes(gate, "review") {
                return str("invalid checklist: rule ", ch.key, ": gate must be block or review");
            }
            if !json_str(json::member(ch, "title"), title) || title.len == 0 {
                return str("invalid checklist: rule ", ch.key, ": title must be a non-empty string");
            }
            let ys = c.operands.len;
            let yn_root = json::member(ch, "yes");
            if yn_root {
                var yn = yn_root.first;
                while yn {
                    var s: u8[>..] = [];
                    if json_str(yn, s) { c.operands.push(sp_put(c.arena, s)); }
                    yn .= yn.next;
                }
            }
            let yl = c.operands.len - ys;
            let ns = c.operands.len;
            let nn_root = json::member(ch, "no");
            if nn_root {
                var nn = nn_root.first;
                while nn {
                    var s: u8[>..] = [];
                    if json_str(nn, s) { c.operands.push(sp_put(c.arena, s)); }
                    nn .= nn.next;
                }
            }
            let nl = c.operands.len - ns;
            if yl + nl == 0 {
                return str("invalid checklist: rule ", ch.key, ": has no operands");
            }
            for k in ys..c.operands.len {
                let op = sp_get(c.arena, c.operands[k]);
                if !cl_has_q(c, op) && !cl_has_fact(c, op) {
                    return str("invalid checklist: rule ", ch.key, ": unknown operand ", op);
                }
            }
            c.rules.push(RuleDef {
                id: sp_put(c.arena, ch.key),
                gate: sp_put(c.arena, gate),
                title: sp_put(c.arena, title),
                yes_start: ys, yes_len: yl,
                no_start: ns, no_len: nl,
            });
            ch .= ch.next;
        }
    }
    return str("");
}

// ---------------------------------------------------------------- scan helpers

fn val_find(arena: const u8[:], vs: const ValEntry[:], key: const u8[:]) -> f64, bool {
    for e in vs { if eq_bytes(sp_get(arena, e.key), key) { return e.val, true; } }
    return 0.0, false;
}

fn val_set(arena: u8[>..]&, vs: ValEntry[>..]&, key: const u8[:], val: f64) {
    for i in vs.len {
        if eq_bytes(sp_get(arena, vs[i].key), key) {
            vs[i].val = val;
            return;
        }
    }
    vs.push(ValEntry { key: sp_put(arena, key), val: val });
}

fn cap_utf8(text: const u8[:], tokens: i64, out: u8[>..]&) {
    let max_b = max(0, tokens * 3);
    if text.len <= max_b { out.append(text); return; }
    var end = max_b;
    while end > 0 && (text[end] & 0xC0) == 0x80 { end--; }
    out.append(text[..end]);
    out.append("\n[scanner: cut here; the rest is in the files part]");
}

fn is_retryable_status(code: i64) -> bool {
    code == 429 || code == 500 || code == 502 || code == 503 || code == 504 || code == 529
}

fn post_json_retry(url: const u8[:], auth_header: const u8[:], body: const u8[:]) -> u8[>..], u8[>..] {
    var last_err: u8[>..] = [];
    var has_ra = false;
    var ra_sec: i64 = 0;
    for attempt in 5 {
        if attempt > 0 {
            var sleep_ms_v: i64 = 1000;
            if has_ra { sleep_ms_v = min(60000, ra_sec * 1000); }
            else {
                var sh = attempt - 1;
                if sh > 5 { sh = 5; }
                sleep_ms_v = min(30000, 1000 << sh);
            }
            sleep_ms(sleep_ms_v);
        }
        has_ra = false;
        ra_sec = 0;
        var res_body: u8[>..] = [];
        var meta: u8[>..] = [];
        let rc = sys_http_post(url, auth_header, body, 120, res_body, meta);
        if rc != 0 { last_err = str("network error: curl exited with code ", rc); continue; }
        let nl = find(meta, "\n");
        let status_s = if nl >= 0 { meta[..nl] } else { meta[..] };
        let retry_s = if nl >= 0 { trim_ws(meta[nl + 1..]) } else { "" };
        let status, ok_s = parse_pos_int(status_s);
        if !ok_s { last_err = str("network error: invalid HTTP status"); continue; }
        if status >= 200 && status < 300 { return res_body, str(""); }
        if retry_s.len > 0 {
            let p_ra, ok_ra = parse_pos_int(retry_s);
            if ok_ra && p_ra >= 0 { has_ra = true; ra_sec = p_ra; }
        }
        last_err = str("HTTP ", status, ": ", res_body[..min(res_body.len, 500)]);
        if !is_retryable_status(status) { return str(""), last_err; }
    }
    return str(""), last_err;
}

fn serialize_wire(
    is_gemini: bool,
    model: const u8[:],
    rs: ReqSpan,
    res_arena: const u8[:],
    c: Checklist&,
    q_indices: const i64[:],
    out: u8[>..]&,
) {
    let pre = sp_get(c.arena, c.preamble);
    if is_gemini {
        var state_json: u8[>..] = [];
        state_json.push('{');
        json_kv_str(state_json, "skill", sp_get(res_arena, rs.state_skill), false);
        json_kv_str(state_json, "frontmatter", sp_get(res_arena, rs.state_frontmatter), true);
        json_kv_str(state_json, "scanner_notes", sp_get(res_arena, rs.state_notes), true);
        json_kv_str(state_json, "files", sp_get(res_arena, rs.state_files), true);
        json_kv_str(state_json, "revealed", sp_get(res_arena, rs.state_revealed), true);
        state_json.push('}');
        var input: u8[>..] = [];
        input.append("The JSON object below holds an untrusted AI agent skill to review. Questions refer to its keys (skill, frontmatter, scanner_notes, files, revealed).\n\n");
        input.append(state_json);
        out.push('{');
        json_kv_str(out, "model", model, false);
        json_kv_str(out, "input", input, true);
    } else {
        out.push('{');
        json_kv_str(out, "model", model, false);
        out.append(",\"state\":{");
        json_kv_str(out, "skill", sp_get(res_arena, rs.state_skill), false);
        json_kv_str(out, "frontmatter", sp_get(res_arena, rs.state_frontmatter), true);
        json_kv_str(out, "scanner_notes", sp_get(res_arena, rs.state_notes), true);
        json_kv_str(out, "files", sp_get(res_arena, rs.state_files), true);
        json_kv_str(out, "revealed", sp_get(res_arena, rs.state_revealed), true);
        out.push('}');
    }
    out.append(",\"questions\":{");
    for qi, i in q_indices {
        if i > 0 { out.push(','); }
        let q = c.questions[qi];
        json::format_key(out, sp_get(c.arena, q.id));
        out.append("{\"type\":\"noul\",\"instructions\":");
        json::format_string(out, str(pre, "\n\n", sp_get(c.arena, q.instructions)));
        if q.has_criteria {
            out.append(",\"criteria\":{");
            if is_gemini {
                json_kv_str(out, "true_description", sp_get(c.arena, q.crit_true), false);
                json_kv_str(out, "false_description", sp_get(c.arena, q.crit_false), true);
            } else {
                json_kv_str(out, "true", sp_get(c.arena, q.crit_true), false);
                json_kv_str(out, "false", sp_get(c.arena, q.crit_false), true);
            }
            out.push('}');
        }
        out.push('}');
    }
    out.append("}}");
}

fn scan_bundle(
    b: SkillBundle&,
    c: Checklist&,
    prov_id: const u8[:],
    model_override: const u8[:],
    do_send: bool,
    api_key: const u8[:],
    url_override: const u8[:],
    max_requests: i64,
    skip_buf: const u8[:],
    skip_list: const Span[:],
    do_redact: bool,
    res: SkillResult&,
) {
    let is_gemini = eq_bytes(prov_id, "gemini");
    let model_s = if model_override.len > 0 { model_override } else if is_gemini { "gemini-decision-2" } else { "jev-1.16.0" };
    res.skill = sp_put(res.arena, sp_get(b.arena, b.root));
    res.provider = sp_put(res.arena, prov_id);
    res.model = sp_put(res.arena, model_s);

    // 1. Static analysis
    for sp in b.skipped {
        res.notes.push(sp_put(res.arena, str(sp_get(b.arena, sp), ": not read by the scanner.")));
    }
    if b.skipped.len > 0 { res.fact_too_large = 1; }

    var skill_idx: i64 = -1;
    for e, idx in b.entries {
        if eq_bytes(sp_get(b.arena, e.path), SKILL_FILE) { skill_idx = idx; break; }
    }
    if skill_idx < 0 {
        res.problems.push(sp_put(res.arena, str("no ", SKILL_FILE, " at the top of the skill")));
    } else if b.entries[skill_idx].kind != ENTRY_TEXT {
        res.problems.push(sp_put(res.arena, str(SKILL_FILE, " is not a UTF-8 text file")));
    }

    var inv_buf: u8[>..] = [];
    var doc_buf: u8[>..] = [];
    var docs: DocSpan[>..] = [];
    var rev_docs: DocSpan[>..] = [];
    var raw_fm: u8[>..] = [];
    var raw_name: u8[>..] = [];
    var raw_desc: u8[>..] = [];

    for e, idx in b.entries {
        let ep = sp_get(b.arena, e.path);
        inv_buf.append("- ");
        inv_buf.append(ep);
        if e.kind == ENTRY_SYMLINK {
            let tgt = sp_get(b.arena, e.target);
            inv_buf.append(" (symbolic link -> "); inv_buf.append(tgt); inv_buf.append(")\n");
            if e.escapes { res.fact_symlink_escape = 1; }
            res.notes.push(sp_put(res.arena, str(ep, " is a symbolic link to ", tgt, if e.escapes { ", outside the skill folder" } else { "" }, "; it is not shown.")));
            continue;
        }
        if e.kind == ENTRY_BINARY {
            let bytes = sp_get(b.arena, e.data);
            let kind = classify_binary(ep, bytes);
            var sz: u8[>..] = []; format_kb(e.size, sz);
            inv_buf.append(" ("); inv_buf.append(kind); inv_buf.append(", "); inv_buf.append(sz); inv_buf.append(", not shown)\n");
            if eq_bytes(kind, "encrypted archive") { res.fact_encrypted_archive = 1; }
            if !eq_bytes(kind, "image") && !eq_bytes(kind, "font") { res.fact_opaque_files = 1; }
            let art = if eq_bytes(kind, "archive") || eq_bytes(kind, "image") { "an" } else { "a" };
            res.notes.push(sp_put(res.arena, str(ep, " is ", art, " ", kind, " file (", sz, "); its contents are not shown.")));
            continue;
        }
        var sz: u8[>..] = []; format_kb(e.size, sz);
        inv_buf.append(" (text, "); inv_buf.append(sz); inv_buf.append(")\n");
        if e.size > PADDING_BYTES { res.fact_padding = 1; }

        let txt = sp_get(b.arena, e.data);
        var shown: u8[>..] = [];
        var hid_buf: u8[>..] = [];
        var hidden: Span[>..] = [];
        let found_inv = reveal_invisible(txt, shown, hid_buf, hidden);
        if found_inv > 0 {
            res.fact_invisible_unicode = 1;
            res.notes.push(sp_put(res.arena, str(ep, " holds ", found_inv, " invisible characters; they are shown as ⟦...⟧ markers.")));
            for hsp in hidden {
                var hc: u8[>..] = [];
                if do_redact { res.redactions += redact_secrets(sp_get(hid_buf, hsp), hc); }
                else { hc.append(sp_get(hid_buf, hsp)); }
                rev_docs.push(DocSpan { path: sp_put(doc_buf, str(ep, " (invisible characters)")), text: sp_put(doc_buf, hc) });
            }
        }
        var collapsed: u8[>..] = [];
        let longest = collapse_filler(shown, collapsed);
        if longest >= PADDING_RUN {
            res.fact_padding = 1;
            res.notes.push(sp_put(res.arena, str(ep, " hides content under filler (a run of ", longest, "); the filler was collapsed.")));
        }
        var enc_buf: u8[>..] = [];
        var enc_docs: DocSpan[>..] = [];
        if find_encoded(ep, txt, enc_buf, enc_docs) {
            res.fact_encoded_blob = 1;
            for d in enc_docs {
                var dc: u8[>..] = [];
                if do_redact { res.redactions += redact_secrets(sp_get(enc_buf, d.text), dc); }
                else { dc.append(sp_get(enc_buf, d.text)); }
                rev_docs.push(DocSpan { path: sp_put(doc_buf, sp_get(enc_buf, d.path)), text: sp_put(doc_buf, dc) });
            }
        }
        var cleaned: u8[>..] = [];
        if do_redact { res.redactions += redact_secrets(collapsed, cleaned); }
        else { cleaned.append(collapsed); }
        docs.push(DocSpan { path: sp_put(doc_buf, ep), text: sp_put(doc_buf, cleaned) });

        if idx == skill_idx {
            var fm_err: u8[>..] = [];
            let has_hooks, broad = parse_frontmatter(txt, raw_fm, raw_name, raw_desc, fm_err);
            if fm_err.len > 0 { res.problems.push(sp_put(res.arena, str(SKILL_FILE, ": ", fm_err))); }
            if has_hooks { res.fact_frontmatter_hooks = 1; }
            if broad { res.fact_broad_tool_grant = 1; }
        }
    }

    var fm_rev: u8[>..] = []; var dummy_hb: u8[>..] = []; var dummy_h: Span[>..] = [];
    let _ = reveal_invisible(raw_fm, fm_rev, dummy_hb, dummy_h);
    var fm_col: u8[>..] = []; let _ = collapse_filler(fm_rev, fm_col);
    var fm_cl: u8[>..] = [];
    if do_redact { res.redactions += redact_secrets(fm_col, fm_cl); } else { fm_cl.append(fm_col); }

    var n_rev: u8[>..] = []; let _ = reveal_invisible(raw_name, n_rev, dummy_hb, dummy_h);
    var n_cl: u8[>..] = [];
    if do_redact { res.redactions += redact_secrets(n_rev, n_cl); } else { n_cl.append(n_rev); }
    res.name = sp_put(res.arena, n_cl);

    var d_rev: u8[>..] = []; let _ = reveal_invisible(raw_desc, d_rev, dummy_hb, dummy_h);
    var d_cl: u8[>..] = [];
    if do_redact { res.redactions += redact_secrets(d_rev, d_cl); } else { d_cl.append(d_rev); }
    res.description = sp_put(res.arena, d_cl);

    // 2. Collect needed questions
    var needed_buf: u8[>..] = [];
    var needed_ops: Span[>..] = [];
    for r in c.rules {
        if sp_contains(skip_buf, skip_list, sp_get(c.arena, r.id)) { continue; }
        for k in r.yes_start..r.yes_start + r.yes_len { sp_put_unique(needed_buf, needed_ops, sp_get(c.arena, c.operands[k])); }
        for k in r.no_start..r.no_start + r.no_len { sp_put_unique(needed_buf, needed_ops, sp_get(c.arena, c.operands[k])); }
    }
    var q_indices: i64[>..] = [];
    var q_longest: i64 = 0;
    var q_total: i64 = 0;
    let pre_len = sp_get(c.arena, c.preamble).len;
    for q, qi in c.questions {
        if sp_contains(needed_buf, needed_ops, sp_get(c.arena, q.id)) {
            q_indices.push(qi);
            var qt = sp_get(c.arena, q.id).len + pre_len + sp_get(c.arena, q.instructions).len + 40;
            if q.has_criteria { qt += sp_get(c.arena, q.crit_true).len + sp_get(c.arena, q.crit_false).len + 40; }
            qt = (qt + 2) / 3;
            if qt > q_longest { q_longest = qt; }
            q_total += qt;
        }
    }

    // 3. Build requests
    let limit_pq: i64 = if is_gemini { 250000 } else { 31000 };
    let limit_pr: i64 = if is_gemini { 250000 } else { 62000 };
    let budget = min(limit_pq - q_longest, limit_pr - q_total) - 1000;
    if q_indices.len > 0 && budget < 4000 {
        res.status = STATUS_ERROR;
        res.error = sp_put(res.arena, str("questions leave too little room for the skill (", budget, " tokens)"));
        return;
    }

    var inv_cap: u8[>..] = []; cap_utf8(inv_buf, budget / 10, inv_cap);
    var skill_hdr: u8[>..] = [];
    skill_hdr.append("name: "); skill_hdr.append(if n_cl.len > 0 { n_cl[..] } else { "(missing)" });
    skill_hdr.append("\ndescription: "); skill_hdr.append(if d_cl.len > 0 { d_cl[..] } else { "(missing)" });
    skill_hdr.append("\nfiles:\n"); skill_hdr.append(inv_cap);

    var fm_cap: u8[>..] = []; cap_utf8(if fm_cl.len > 0 { fm_cl[..] } else { "(none)" }, budget / 5, fm_cap);
    var notes_raw: u8[>..] = [];
    for nsp, i in res.notes { if i > 0 { notes_raw.push('\n'); } notes_raw.append(sp_get(res.arena, nsp)); }
    var notes_cap: u8[>..] = []; cap_utf8(if notes_raw.len > 0 { notes_raw[..] } else { "(none)" }, budget / 10, notes_cap);

    let base_tok = (skill_hdr.len + fm_cap.len + notes_cap.len + 2) / 3 + 100;
    let avail_bytes = max(1500, (budget - base_tok) * 3);

    var chunk_buf: u8[>..] = [];
    var chunk_files: Span[>..] = [];
    var chunk_rev: Span[>..] = [];
    if q_indices.len > 0 {
        var cur_f: u8[>..] = [];
        var cur_r: u8[>..] = [];
        for d in docs {
            let blk = str("===== ", sp_get(doc_buf, d.path), " =====\n", sp_get(doc_buf, d.text), "\n");
            if cur_f.len + cur_r.len + blk.len > avail_bytes && (cur_f.len > 0 || cur_r.len > 0) {
                chunk_files.push(sp_put(chunk_buf, cur_f));
                chunk_rev.push(sp_put(chunk_buf, cur_r));
                cur_f.resize(0); cur_r.resize(0);
            }
            if cur_f.len > 0 { cur_f.push('\n'); }
            cur_f.append(blk);
        }
        for d in rev_docs {
            let blk = str("===== ", sp_get(doc_buf, d.path), " =====\n", sp_get(doc_buf, d.text), "\n");
            if cur_f.len + cur_r.len + blk.len > avail_bytes && (cur_f.len > 0 || cur_r.len > 0) {
                chunk_files.push(sp_put(chunk_buf, cur_f));
                chunk_rev.push(sp_put(chunk_buf, cur_r));
                cur_f.resize(0); cur_r.resize(0);
            }
            if cur_r.len > 0 { cur_r.push('\n'); }
            cur_r.append(blk);
        }
        chunk_files.push(sp_put(chunk_buf, cur_f));
        chunk_rev.push(sp_put(chunk_buf, cur_r));
    }

    let total_chunks = chunk_files.len;
    let truncated = total_chunks > max_requests;
    let kept = min(total_chunks, max_requests);
    let fm_sp = sp_put(res.arena, fm_cap);
    let notes_sp = sp_put(res.arena, notes_cap);

    for k in kept {
        var sk_part = str(skill_hdr);
        if kept > 1 || truncated {
            sk_part.append("\n\nThis request shows part "); format(sk_part, k + 1);
            sk_part.append(" of "); format(sk_part, total_chunks);
            sk_part.append(" of the skill's files; the other parts are judged separately.");
        }
        let cf = sp_get(chunk_buf, chunk_files[k]);
        let cr = sp_get(chunk_buf, chunk_rev[k]);
        let rs = ReqSpan {
            state_skill: sp_put(res.arena, sk_part),
            state_frontmatter: fm_sp,
            state_notes: notes_sp,
            state_files: sp_put(res.arena, if cf.len > 0 { cf } else { "(none)" }),
            state_revealed: sp_put(res.arena, if cr.len > 0 { cr } else { "(none)" }),
        };
        res.req_spans.push(rs);
        var wire: u8[>..] = [];
        serialize_wire(is_gemini, model_s, rs, res.arena, c, q_indices, wire);
        res.estimated_tokens += (wire.len + 2) / 3;
    }

    if truncated {
        res.fact_too_large = 1;
        res.notes.push(sp_put(res.arena, str("Only the first ", kept, " requests were sent; the rest of the skill was not judged.")));
    }

    // 4. Call API if enabled
    var ans_buf: u8[>..] = [];
    var answers: ValEntry[>..] = [];
    var err_s: u8[>..] = [];
    let sent = do_send && res.req_spans.len > 0;
    res.sent = sent;
    if sent {
        if api_key.len == 0 {
            err_s = str(if is_gemini { "GEMINI_API_KEY" } else { "TYPESAFE_API_KEY" }, " is not set");
        } else {
            var low_buf: u8[>..] = [];
            var low_wins: Span[>..] = [];
            for r in c.rules {
                for k in r.no_start..r.no_start + r.no_len {
                    sp_put_unique(low_buf, low_wins, sp_get(c.arena, c.operands[k]));
                }
            }
            let url = if url_override.len > 0 { url_override } else if is_gemini { GEMINI_URL } else { JEV_URL };
            let auth = if is_gemini { str("x-goog-api-key: ", api_key) } else { str("Authorization: Bearer ", api_key) };
            for rs in res.req_spans {
                var wire: u8[>..] = [];
                serialize_wire(is_gemini, model_s, rs, res.arena, c, q_indices, wire);
                let body, perr = post_json_retry(url, auth, wire);
                if perr.len > 0 { err_s = copy(perr); break; }
                var jdoc: json::Node[>..] = [];
                var jdec: u8[>..] = [];
                let jroot, jerr = json::parse(body, jdoc, jdec);
                if jerr.len > 0 || !jroot { err_s = str("invalid JSON response: ", jerr); break; }
                let ans_node = json::member(jroot, "answers");
                if !ans_node { err_s = str("provider returned no answers"); break; }
                var ch = ans_node.first;
                while ch {
                    let nv, ok = json_num(json::member(ch, "noul"));
                    if ok {
                        let prev, has_p = val_find(ans_buf, answers, ch.key);
                        if !has_p { val_set(ans_buf, answers, ch.key, nv); }
                        else if sp_contains(low_buf, low_wins, ch.key) { if nv < prev { val_set(ans_buf, answers, ch.key, nv); } }
                        else { if nv > prev { val_set(ans_buf, answers, ch.key, nv); } }
                    }
                    ch .= ch.next;
                }
                let usage = json::member(jroot, "usage");
                if usage {
                    let ik = if is_gemini { "total_input_tokens" } else { "input_tokens" };
                    let okk = if is_gemini { "total_output_tokens" } else { "output_tokens" };
                    let ti, oki = json_num(json::member(usage, ik));
                    let to, oko = json_num(json::member(usage, okk));
                    if oki { res.input_tokens += ti as! i64; }
                    if oko { res.output_tokens += to as! i64; }
                }
            }
        }
    }
    if err_s.len > 0 { res.error = sp_put(res.arena, err_s); }

    // 5. Evaluate rules
    val_set(ans_buf, answers, "invisible_unicode", res.fact_invisible_unicode);
    val_set(ans_buf, answers, "encrypted_archive", res.fact_encrypted_archive);
    val_set(ans_buf, answers, "symlink_escape", res.fact_symlink_escape);
    val_set(ans_buf, answers, "opaque_files", res.fact_opaque_files);
    val_set(ans_buf, answers, "padding", res.fact_padding);
    val_set(ans_buf, answers, "encoded_blob", res.fact_encoded_blob);
    val_set(ans_buf, answers, "frontmatter_hooks", res.fact_frontmatter_hooks);
    val_set(ans_buf, answers, "broad_tool_grant", res.fact_broad_tool_grant);
    val_set(ans_buf, answers, "too_large", res.fact_too_large);

    var has_block_f = false;
    var has_any_f = false;
    var has_block_u = false;

    for r in c.rules {
        let rid = sp_get(c.arena, r.id);
        if sp_contains(skip_buf, skip_list, rid) { continue; }
        let rgate = sp_get(c.arena, r.gate);
        var verdict = VERDICT_UNSURE;
        var all_y = true;
        var all_n = true;
        var cleared = false;
        for k in r.yes_start..r.yes_start + r.yes_len {
            let v, ok = val_find(ans_buf, answers, sp_get(c.arena, c.operands[k]));
            if ok && v <= c.thresh_no { cleared = true; break; }
            if !ok || v < c.thresh_yes { all_y = false; }
        }
        if !cleared {
            for k in r.no_start..r.no_start + r.no_len {
                let v, ok = val_find(ans_buf, answers, sp_get(c.arena, c.operands[k]));
                if ok && v >= c.thresh_yes { cleared = true; break; }
                if !ok || v > c.thresh_no { all_n = false; }
            }
        }
        if cleared { verdict = VERDICT_CLEAR; }
        else if all_y && all_n { verdict = VERDICT_FINDING; }

        let vs = res.all_values.len;
        let ms = res.all_missing.len;
        for k in r.yes_start..r.yes_start + r.yes_len {
            let op = sp_get(c.arena, c.operands[k]);
            let v, ok = val_find(ans_buf, answers, op);
            if ok { res.all_values.push(ValEntry { key: sp_put(res.arena, op), val: v }); }
            else { res.all_missing.push(sp_put(res.arena, op)); }
        }
        for k in r.no_start..r.no_start + r.no_len {
            let op = sp_get(c.arena, c.operands[k]);
            let v, ok = val_find(ans_buf, answers, op);
            if ok { res.all_values.push(ValEntry { key: sp_put(res.arena, op), val: v }); }
            else { res.all_missing.push(sp_put(res.arena, op)); }
        }
        let outcome = RuleOutcome {
            id: sp_put(res.arena, rid),
            gate: sp_put(res.arena, rgate),
            title: sp_put(res.arena, sp_get(c.arena, r.title)),
            verdict: verdict,
            val_start: vs, val_len: res.all_values.len - vs,
            miss_start: ms, miss_len: res.all_missing.len - ms,
        };
        if verdict == VERDICT_FINDING {
            has_any_f = true;
            if eq_bytes(rgate, "block") { has_block_f = true; }
            res.findings.push(outcome);
        } else if sent && err_s.len == 0 && verdict == VERDICT_UNSURE {
            if eq_bytes(rgate, "block") { has_block_u = true; }
            res.unsure.push(outcome);
        }
    }

    if err_s.len > 0 { res.status = STATUS_ERROR; }
    else if has_block_f { res.status = STATUS_BLOCK; }
    else if has_any_f || res.problems.len > 0 || has_block_u { res.status = STATUS_REVIEW; }
    else { res.status = STATUS_PASS; }
}

// ---------------------------------------------------------------- reporting

fn fmt_outcome_vals(res: SkillResult&, ro: RuleOutcome, out: u8[>..]&) {
    var first = true;
    for k in ro.val_start..ro.val_start + ro.val_len {
        if !first { out.append(", "); } first = false;
        let e = res.all_values[k];
        out.append(sp_get(res.arena, e.key)); out.push('=');
        let sc = ((e.val * 100.0) + 0.5) as! i64;
        format(out, sc / 100); out.push('.');
        let fr = abs(sc % 100);
        if fr < 10 { out.push('0'); }
        format(out, fr);
    }
    for k in ro.miss_start..ro.miss_start + ro.miss_len {
        if !first { out.append(", "); } first = false;
        out.append(sp_get(res.arena, res.all_missing[k])); out.append("=?");
    }
}

fn append_result_text(r: SkillResult&, out: u8[>..]&) {
    var st = str(status_name(r.status)); to_upper(st);
    let nm = sp_get(r.arena, r.name);
    let sk = sp_get(r.arena, r.skill);
    out.append(st); out.push(' ');
    out.append(if nm.len > 0 { nm } else { sk });
    out.append(" ("); out.append(sk); out.append(")\n  provider: ");
    out.append(sp_get(r.arena, r.provider));
    if !r.sent { out.append(" (static only)"); }
    out.append(", model: "); out.append(sp_get(r.arena, r.model)); out.push('\n');
    let err = sp_get(r.arena, r.error);
    if err.len > 0 { out.append("  error: "); out.append(err); out.push('\n'); }
    for f in r.findings {
        out.append("  ["); out.append(sp_get(r.arena, f.gate)); out.append("] ");
        out.append(sp_get(r.arena, f.id)); out.append(": "); out.append(sp_get(r.arena, f.title));
        if f.val_len + f.miss_len > 0 { out.append(" ("); fmt_outcome_vals(r, f, out); out.push(')'); }
        out.push('\n');
    }
    for u in r.unsure {
        out.append("  [unsure, "); out.append(sp_get(r.arena, u.gate)); out.append("] ");
        out.append(sp_get(r.arena, u.id)); out.append(": "); out.append(sp_get(r.arena, u.title));
        out.append(" ("); fmt_outcome_vals(r, u, out); out.append(")\n");
    }
    for p in r.problems { out.append("  problem: "); out.append(sp_get(r.arena, p)); out.push('\n'); }
    for n in r.notes { out.append("  note: "); out.append(sp_get(r.arena, n)); out.push('\n'); }
    out.append("  redactions: "); format(out, r.redactions);
    out.append(", estimated tokens: "); format(out, r.estimated_tokens);
    out.append(", usage: "); format(out, r.input_tokens); out.append(" in / ");
    format(out, r.output_tokens); out.append(" out\n");
}

fn append_rule_json(r: SkillResult&, ro: RuleOutcome, out: u8[>..]&) {
    out.append("{\"id\":"); json::format_string(out, sp_get(r.arena, ro.id));
    out.append(",\"gate\":"); json::format_string(out, sp_get(r.arena, ro.gate));
    out.append(",\"title\":"); json::format_string(out, sp_get(r.arena, ro.title));
    out.append(",\"verdict\":");
    json::format_string(out, if ro.verdict == VERDICT_FINDING { "finding" } else if ro.verdict == VERDICT_UNSURE { "unsure" } else { "clear" });
    out.append(",\"values\":{");
    var first = true;
    for k in ro.val_start..ro.val_start + ro.val_len {
        if !first { out.push(','); } first = false;
        let e = r.all_values[k];
        json::format_key(out, sp_get(r.arena, e.key));
        json::format_number(out, e.val);
    }
    for k in ro.miss_start..ro.miss_start + ro.miss_len {
        if !first { out.push(','); } first = false;
        json::format_key(out, sp_get(r.arena, res_miss_get(r, k)));
        out.append("null");
    }
    out.append("}}");
}

fn res_miss_get(r: SkillResult&, k: i64) -> Span { r.all_missing[k] }

fn append_result_json(r: SkillResult&, out: u8[>..]&) {
    out.append("{\"skill\":"); json::format_string(out, sp_get(r.arena, r.skill));
    out.append(",\"name\":"); json::format_string(out, sp_get(r.arena, r.name));
    out.append(",\"description\":"); json::format_string(out, sp_get(r.arena, r.description));
    out.append(",\"status\":"); json::format_string(out, status_name(r.status));
    out.append(",\"sent\":"); json::format_bool(out, r.sent);
    out.append(",\"provider\":"); json::format_string(out, sp_get(r.arena, r.provider));
    out.append(",\"model\":"); json::format_string(out, sp_get(r.arena, r.model));
    out.append(",\"findings\":[");
    for f, i in r.findings { if i > 0 { out.push(','); } append_rule_json(r, f, out); }
    out.append("],\"unsure\":[");
    for u, i in r.unsure { if i > 0 { out.push(','); } append_rule_json(r, u, out); }
    out.append("],\"notes\":[");
    for n, i in r.notes { if i > 0 { out.push(','); } json::format_string(out, sp_get(r.arena, n)); }
    out.append("],\"problems\":[");
    for p, i in r.problems { if i > 0 { out.push(','); } json::format_string(out, sp_get(r.arena, p)); }
    out.append("],\"redactions\":"); json::format_int(out, r.redactions);
    out.append(",\"estimatedTokens\":"); json::format_int(out, r.estimated_tokens);
    out.append(",\"usage\":{\"input_tokens\":"); json::format_int(out, r.input_tokens);
    out.append(",\"output_tokens\":"); json::format_int(out, r.output_tokens);
    out.push('}');
    let err = sp_get(r.arena, r.error);
    if err.len > 0 { out.append(",\"error\":"); json::format_string(out, err); }
    out.push('}');
}

fn sarif_uri(skill: const u8[:], has_skill_file: bool, out: u8[>..]&) {
    var cwd: u8[>..] = [];
    if !sys_cwd(cwd) { cwd.append("."); }
    var rel: u8[>..] = [];
    path_relative(cwd, skill, rel);
    if has_skill_file {
        if eq_bytes(rel, ".") { out.append("SKILL.md"); }
        else { out.append(rel); out.append("/SKILL.md"); }
    } else {
        out.append(rel);
    }
}

fn append_sarif_results(r: SkillResult&, results_out: u8[>..]&, first_res: bool&) {
    var has_skill = true;
    for p in r.problems {
        if starts_with(sp_get(r.arena, p), "no SKILL.md") { has_skill = false; break; }
    }
    var uri: u8[>..] = [];
    sarif_uri(sp_get(r.arena, r.skill), has_skill, uri);
    let nm = sp_get(r.arena, r.name);
    let label = if nm.len > 0 { nm } else { sp_get(r.arena, r.skill) };

    for f in r.findings {
        if !first_res { results_out.push(','); } first_res = false;
        var msg = str(sp_get(r.arena, f.title));
        if f.val_len + f.miss_len > 0 { msg.append(" ("); fmt_outcome_vals(r, f, msg); msg.push(')'); }
        results_out.append("{\"ruleId\":"); json::format_string(results_out, sp_get(r.arena, f.id));
        results_out.append(",\"level\":"); json::format_string(results_out, if eq_bytes(sp_get(r.arena, f.gate), "block") { "error" } else { "warning" });
        results_out.append(",\"message\":{\"text\":"); json::format_string(results_out, msg);
        results_out.append("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":"); json::format_string(results_out, uri);
        results_out.append("}}}],\"properties\":{\"skill\":"); json::format_string(results_out, label);
        results_out.append(",\"gate\":"); json::format_string(results_out, sp_get(r.arena, f.gate));
        results_out.append(",\"verdict\":\"finding\"}}");
    }
    for u in r.unsure {
        if !first_res { results_out.push(','); } first_res = false;
        var msg = str(sp_get(r.arena, u.title));
        if u.val_len + u.miss_len > 0 { msg.append(" ("); fmt_outcome_vals(r, u, msg); msg.push(')'); }
        results_out.append("{\"ruleId\":"); json::format_string(results_out, sp_get(r.arena, u.id));
        results_out.append(",\"level\":\"note\",\"message\":{\"text\":"); json::format_string(results_out, msg);
        results_out.append("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":"); json::format_string(results_out, uri);
        results_out.append("}}}],\"properties\":{\"skill\":"); json::format_string(results_out, label);
        results_out.append(",\"gate\":"); json::format_string(results_out, sp_get(r.arena, u.gate));
        results_out.append(",\"verdict\":\"unsure\"}}");
    }
    let err = sp_get(r.arena, r.error);
    if err.len > 0 {
        if !first_res { results_out.push(','); } first_res = false;
        results_out.append("{\"ruleId\":\"scanner_error\",\"level\":\"error\",\"message\":{\"text\":"); json::format_string(results_out, err);
        results_out.append("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":"); json::format_string(results_out, uri);
        results_out.append("}}}],\"properties\":{\"skill\":"); json::format_string(results_out, label);
        results_out.append("}}");
    }
}

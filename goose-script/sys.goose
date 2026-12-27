// Bindings to sys.c plus the string arena (Span + StrPool) and path/UTF-8 helpers.

import std;
import os;

extern fn sys_is_symlink(path: const u8[:]) -> bool = "gs_sys_is_symlink";
extern fn sys_is_file(path: const u8[:]) -> bool = "gs_sys_is_file";
extern fn sys_is_dir(path: const u8[:]) -> bool = "gs_sys_is_dir";
extern fn sys_file_size(path: const u8[:]) -> i64 = "gs_sys_file_size";
extern fn sys_readlink(path: const u8[:], out: u8[>..]&) -> bool = "gs_sys_readlink";
extern fn sys_realpath(path: const u8[:], out: u8[>..]&) -> bool = "gs_sys_realpath";
extern fn sys_cwd(out: u8[>..]&) -> bool = "gs_sys_cwd";
extern fn sys_exit(code: i64) = "gs_sys_exit";
extern fn sys_http_post(
    url: const u8[:],
    auth_header: const u8[:],
    body: const u8[:],
    timeout_sec: i64,
    out_body: u8[>..]&,
    out_meta: u8[>..]&,
) -> i64 = "gs_sys_http_post";
extern fn sys_git(
    root: const u8[:],
    a1: const u8[:],
    a2: const u8[:],
    a3: const u8[:],
    a4: const u8[:],
    out: u8[>..]&,
) -> i64 = "gs_sys_git";

// Fixed-size slice descriptor into a grow-only byte arena.
struct Span {
    off: i64 = 0,
    len: i64 = 0,
}

fn sp_get(buf: const u8[:], s: Span) -> const u8[:] {
    buf[s.off..s.off + s.len]
}

fn sp_put(buf: u8[>..]&, s: const u8[:]) -> Span {
    let off = buf.len;
    buf.append(s);
    return Span { off: off, len: s.len };
}

fn sp_put_unique(buf: u8[>..]&, list: Span[>..]&, s: const u8[:]) {
    for item in list {
        if eq_bytes(sp_get(buf, item), s) { return; }
    }
    list.push(sp_put(buf, s));
}

fn sp_contains(buf: const u8[:], list: const Span[:], s: const u8[:]) -> bool {
    for item in list {
        if eq_bytes(sp_get(buf, item), s) { return true; }
    }
    return false;
}

fn eq_bytes(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn eq_ignore_case(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        var ca = a[i];
        var cb = b[i];
        if ca >= 'A' && ca <= 'Z' { ca += 32; }
        if cb >= 'A' && cb <= 'Z' { cb += 32; }
        if ca != cb { return false; }
    }
    return true;
}

fn str_less(a: const u8[:], b: const u8[:]) -> bool {
    let n = min(a.len, b.len);
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

fn sp_sort(buf: const u8[:], list: Span[:]) {
    var i = 1;
    while i < list.len {
        var j = i;
        while j > 0 && str_less(sp_get(buf, list[j]), sp_get(buf, list[j - 1])) {
            let tmp = list[j];
            list[j] = list[j - 1];
            list[j - 1] = tmp;
            j--;
        }
        i++;
    }
}

fn sp_split_lines(buf: u8[>..]&, s: const u8[:], out: Span[>..]&) {
    var i = 0;
    while i < s.len {
        let start = i;
        while i < s.len && s[i] != '\n' { i++; }
        var line = s[start..i];
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[..line.len - 1]; }
        if line.len > 0 { out.push(sp_put(buf, line)); }
        i++;
    }
}

fn trim_ws(s: const u8[:]) -> const u8[:] {
    var lo = 0;
    var hi = s.len;
    while lo < hi && (s[lo] == ' ' || s[lo] == '\t' || s[lo] == '\r' || s[lo] == '\n') { lo++; }
    while hi > lo && (s[hi - 1] == ' ' || s[hi - 1] == '\t' || s[hi - 1] == '\r' || s[hi - 1] == '\n') { hi--; }
    return s[lo..hi];
}

fn is_ascii_digit(c: u8) -> bool { c >= '0' && c <= '9' }
fn is_ascii_alpha(c: u8) -> bool { (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }
fn is_ascii_alnum(c: u8) -> bool { is_ascii_alpha(c) || is_ascii_digit(c) }
fn is_hex_digit(c: u8) -> bool {
    is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
fn is_b64_char(c: u8) -> bool {
    is_ascii_alnum(c) || c == '+' || c == '/' || c == '_' || c == '-'
}
fn hex_char(v: u8) -> u8 { "0123456789ABCDEF"[v & 15] }

fn decode_utf8_at(s: const u8[:], pos: i64) -> i64, i64 {
    let b0 = s[pos] as i64;
    if b0 < 0x80 { return b0, 1; }
    if b0 >= 0xC2 && b0 <= 0xDF && pos + 1 < s.len {
        let b1 = s[pos + 1] as i64;
        if (b1 & 0xC0) == 0x80 { return ((b0 & 0x1F) << 6) | (b1 & 0x3F), 2; }
    }
    if b0 >= 0xE0 && b0 <= 0xEF && pos + 2 < s.len {
        let b1 = s[pos + 1] as i64;
        let b2 = s[pos + 2] as i64;
        if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 {
            let cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
            if cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF) { return cp, 3; }
        }
    }
    if b0 >= 0xF0 && b0 <= 0xF4 && pos + 3 < s.len {
        let b1 = s[pos + 1] as i64;
        let b2 = s[pos + 2] as i64;
        let b3 = s[pos + 3] as i64;
        if (b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80 {
            let cp = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
            if cp >= 0x10000 && cp <= 0x10FFFF { return cp, 4; }
        }
    }
    return -1, 1;
}

fn is_valid_utf8(s: const u8[:]) -> bool {
    var i = 0;
    while i < s.len {
        let cp, n = decode_utf8_at(s, i);
        if cp < 0 { return false; }
        i += n;
    }
    return true;
}

fn parse_pos_int(s: const u8[:]) -> i64, bool {
    let t = trim_ws(s);
    if t.len == 0 { return 0, false; }
    var v: i64 = 0;
    for c in t {
        if !is_ascii_digit(c) { return 0, false; }
        v = v * 10 + (c - '0');
    }
    return v, true;
}

fn append_crlf_normalized(out: u8[>..]&, s: const u8[:]) {
    var i = 0;
    while i < s.len {
        if s[i] == '\r' {
            out.push('\n');
            if i + 1 < s.len && s[i + 1] == '\n' { i++; }
        } else {
            out.push(s[i]);
        }
        i++;
    }
}

fn path_join(a: const u8[:], b: const u8[:], out: u8[>..]&) {
    if a.len == 0 { out.append(b); return; }
    if b.len > 0 && b[0] == '/' { out.append(b); return; }
    out.append(a);
    if a[a.len - 1] != '/' { out.push('/'); }
    out.append(b);
}

fn path_basename(p: const u8[:]) -> const u8[:] {
    var i = p.len;
    while i > 0 && p[i - 1] == '/' { i--; }
    let end = i;
    while i > 0 && p[i - 1] != '/' { i--; }
    return p[i..end];
}

fn path_dirname(p: const u8[:]) -> const u8[:] {
    var i = p.len;
    while i > 0 && p[i - 1] == '/' { i--; }
    while i > 0 && p[i - 1] != '/' { i--; }
    while i > 1 && p[i - 1] == '/' { i--; }
    if i == 0 { return "."; }
    return p[..i];
}

fn path_ext_lower(p: const u8[:], out: u8[>..]&) {
    let base = path_basename(p);
    var dot: i64 = -1;
    var i = base.len - 1;
    while i > 0 {
        if base[i] == '.' { dot = i; break; }
        i--;
    }
    if dot < 0 { return; }
    for j in dot..base.len {
        var c = base[j];
        if c >= 'A' && c <= 'Z' { c += 32; }
        out.push(c);
    }
}

fn path_normalize_posix(raw: const u8[:], out: u8[>..]&) {
    let is_abs = raw.len > 0 && raw[0] == '/';
    var seg_buf: u8[>..] = [];
    var parts: Span[>..] = [];
    var i = 0;
    while i < raw.len {
        while i < raw.len && (raw[i] == '/' || raw[i] == '\\') { i++; }
        if i >= raw.len { break; }
        let start = i;
        while i < raw.len && raw[i] != '/' && raw[i] != '\\' { i++; }
        let seg = raw[start..i];
        if eq_bytes(seg, ".") { continue; }
        if eq_bytes(seg, "..") {
            if parts.len > 0 && !eq_bytes(sp_get(seg_buf, parts[parts.len - 1]), "..") {
                parts.pop();
            } else if !is_abs {
                parts.push(sp_put(seg_buf, ".."));
            }
        } else {
            parts.push(sp_put(seg_buf, seg));
        }
    }
    if is_abs { out.push('/'); }
    for k in parts.len {
        if k > 0 { out.push('/'); }
        out.append(sp_get(seg_buf, parts[k]));
    }
    if out.len == 0 { out.push('.'); }
}

fn path_resolve_abs(p: const u8[:], out: u8[>..]&) {
    var real: u8[>..] = [];
    if sys_realpath(p, real) {
        out.append(real);
        return;
    }
    if p.len > 0 && p[0] == '/' {
        path_normalize_posix(p, out);
        return;
    }
    var cwd: u8[>..] = [];
    if !sys_cwd(cwd) { cwd.append("."); }
    var joined: u8[>..] = [];
    path_join(cwd, p, joined);
    path_normalize_posix(joined, out);
}

fn path_inside(root: const u8[:], candidate: const u8[:]) -> bool {
    if eq_bytes(root, candidate) { return true; }
    var r = root;
    if r.len > 1 && r[r.len - 1] == '/' { r = r[..r.len - 1]; }
    return candidate.len > r.len && starts_with(candidate, r) && candidate[r.len] == '/';
}

fn path_relative(base: const u8[:], target: const u8[:], out: u8[>..]&) {
    var b: u8[>..] = [];
    var t: u8[>..] = [];
    path_normalize_posix(base, b);
    path_normalize_posix(target, t);
    if eq_bytes(b, t) { out.push('.'); return; }
    var prefix = b.len;
    if b.len > 1 && b[b.len - 1] == '/' { prefix--; }
    if t.len > prefix && eq_bytes(t[..prefix], b[..prefix]) && t[prefix] == '/' {
        out.append(t[prefix + 1..]);
        return;
    }
    out.append(t);
}

fn format_kb(bytes: i64, out: u8[>..]&) {
    if bytes < 1024 {
        format(out, bytes);
        out.append(" B");
        return;
    }
    let tenths = (bytes * 10 + 512) / 1024;
    format(out, tenths / 10);
    out.push('.');
    format(out, tenths % 10);
    out.append(" KB");
}

fn contains_str(hay: const u8[:], needle: const u8[:]) -> bool {
    find(hay, needle) >= 0
}

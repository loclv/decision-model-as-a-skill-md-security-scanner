// skill-md-security-scanner (Goose port)
//
//   goose run main.goose -- scan <paths...> [options]
//   goose run main.goose -- cases [options]
//   goose run main.goose -- rules [options]
//   goose build main.goose && ./skill-scan scan <paths...> [options]

import std;
import os;
import json;
import base64;
import sys;
import scanner;

let VERSION = "0.1.0";

fn print_help() {
    write_stdout(
        "skill-md-security-scanner 0.1.0 (goose)\n\n"
    );
    write_stdout(
        "Scan AI agent skill folders (SKILL.md and every bundled file) with a security\nchecklist and a decision model as the judge.\n\nUsage:\n  skill-scan scan [paths...] [options]\n  skill-scan cases [options]\n  skill-scan rules [options]\n\nOptions:\n  --provider <jev|gemini>          Decision API (default: jev)\n  --model <id>                     Model id (default: provider default)\n  --checklist <dir>                Checklist folder (default: ../security-checklist)\n  --api-key <key>                  API key (default: TYPESAFE_API_KEY or GEMINI_API_KEY)\n  --url <url>                      Override the API endpoint (env: *_API_URL)\n  --no-send                        Static rules only; do not call the API\n  --send                           Call the API (for cases)\n  --format <text|json|sarif>       Report format (default: text)\n  --output <file>                  Write the report to a file (default: stdout)\n  --fail-on <block|review|never>   Exit 1 at this status (default: block)\n  --skip-rule <id>                 Skip a rule; repeat or comma-separate\n  --max-requests <n>               Requests per skill before too_large (default: 12)\n  --no-redact                      Do not remove secrets and emails before sending\n  --changed                        Scan skills changed in git\n  --base <ref>                     Git base for --changed (default: HEAD)\n  --root <dir>                     Git root for --changed (default: .)\n  --cases <file>                   Cases file (default: <checklist>/cases.json)\n  --filter <text>                  Only cases whose id or technique contains text\n  --dump                           Print the API request bodies and exit\n  --help, -h                       Show this help\n  --version, -v                    Show the version\n"
    );
}

fn default_checklist_dir(out: u8[>..]&) {
    var rdir: u8[>..] = [];
    if resource_dir(rdir) {
        var joined: u8[>..] = [];
        path_join(rdir, "../security-checklist", joined);
        var norm: u8[>..] = [];
        path_normalize_posix(joined, norm);
        if sys_is_dir(norm) {
            out.append(norm);
            return;
        }
    }
    out.append("../security-checklist");
}

fn write_output(text: const u8[:], output_path: const u8[:]) -> bool {
    if output_path.len > 0 {
        if !write_file(output_path, text) {
            write_stderr(str("error: cannot write ", output_path, "\n"));
            return false;
        }
        write_stderr(str("Wrote ", output_path, "\n"));
        return true;
    }
    write_stdout(text);
    return true;
}

fn split_commas(buf: u8[>..]&, val: const u8[:], out: Span[>..]&) {
    var i = 0;
    while i < val.len {
        let s = i;
        while i < val.len && val[i] != ',' { i++; }
        let part = trim_ws(val[s..i]);
        if part.len > 0 { sp_put_unique(buf, out, part); }
        i++;
    }
}

fn main() {
    let argv = args();
    var command: u8[>..] = str("scan");
    var saw_cmd = false;
    var pos_buf: u8[>..] = [];
    var positionals: Span[>..] = [];
    var skip_buf: u8[>..] = [];
    var skip_rules: Span[>..] = [];
    var provider: u8[>..] = str("jev");
    var model: u8[>..] = [];
    var checklist_dir: u8[>..] = [];
    var api_key: u8[>..] = [];
    var url: u8[>..] = [];
    var fmt: u8[>..] = str("text");
    var output: u8[>..] = [];
    var fail_on: u8[>..] = str("block");
    var max_requests: i64 = 12;
    var base: u8[>..] = str("HEAD");
    var root: u8[>..] = str(".");
    var cases_path: u8[>..] = [];
    var filter: u8[>..] = [];
    var no_send = false;
    var send_flag = false;
    var dump = false;
    var changed = false;
    var no_redact = false;
    var help = false;
    var version = false;

    var i = 1;
    while i < argv.len {
        let arg = argv[i];
        if arg.len == 0 || arg[0] != '-' || eq_bytes(arg, "-") {
            if !saw_cmd && (eq_bytes(arg, "scan") || eq_bytes(arg, "cases") || eq_bytes(arg, "rules") || eq_bytes(arg, "help")) {
                command = str(arg); saw_cmd = true;
            } else {
                positionals.push(sp_put(pos_buf, arg));
            }
            i++; continue;
        }
        var body = arg;
        if starts_with(body, "--") { body = body[2..]; }
        else if starts_with(body, "-") { body = body[1..]; }
        let eq = find(body, "=");
        let name = if eq >= 0 { body[..eq] } else { body };
        let has_inline = eq >= 0;
        let inline_val = if eq >= 0 { body[eq + 1..] } else { "" };

        if eq_bytes(name, "help") || eq_bytes(name, "h") { help = true; i++; continue; }
        if eq_bytes(name, "version") || eq_bytes(name, "v") { version = true; i++; continue; }
        if eq_bytes(name, "no-send") { no_send = true; i++; continue; }
        if eq_bytes(name, "send") { send_flag = true; i++; continue; }
        if eq_bytes(name, "dump") { dump = true; i++; continue; }
        if eq_bytes(name, "changed") { changed = true; i++; continue; }
        if eq_bytes(name, "no-redact") { no_redact = true; i++; continue; }

        var val: u8[>..] = [];
        if has_inline { val.append(inline_val); }
        else {
            i++;
            if i >= argv.len { write_stderr(str("error: --", name, " needs a value\n")); sys_exit(2); }
            val.append(argv[i]);
        }

        if eq_bytes(name, "provider") { provider = copy(val); }
        else if eq_bytes(name, "model") { model = copy(val); }
        else if eq_bytes(name, "checklist") { checklist_dir = copy(val); }
        else if eq_bytes(name, "api-key") { api_key = copy(val); }
        else if eq_bytes(name, "url") { url = copy(val); }
        else if eq_bytes(name, "format") { fmt = copy(val); }
        else if eq_bytes(name, "output") { output = copy(val); }
        else if eq_bytes(name, "fail-on") { fail_on = copy(val); }
        else if eq_bytes(name, "skip-rule") { split_commas(skip_buf, val, skip_rules); }
        else if eq_bytes(name, "base") { base = copy(val); }
        else if eq_bytes(name, "root") { root = copy(val); }
        else if eq_bytes(name, "cases") { cases_path = copy(val); }
        else if eq_bytes(name, "filter") { filter = copy(val); }
        else if eq_bytes(name, "max-requests") {
            let n, ok = parse_pos_int(val);
            if !ok || n < 1 { write_stderr("error: --max-requests must be a positive integer\n"); sys_exit(2); }
            max_requests = n;
        } else {
            write_stderr(str("error: unknown option: --", name, "\n"));
            sys_exit(2);
        }
        i++;
    }

    if version { write_stdout(str(VERSION, "\n")); sys_exit(0); }
    if help || eq_bytes(command, "help") { print_help(); sys_exit(0); }

    if checklist_dir.len == 0 { default_checklist_dir(checklist_dir); }
    var cl = Checklist {};
    let cl_err = load_checklist(checklist_dir, cl);
    if cl_err.len > 0 { write_stderr(str("error: ", cl_err, "\n")); sys_exit(2); }

    if eq_bytes(command, "rules") {
        var out: u8[>..] = [];
        for r in cl.rules {
            let g = sp_get(cl.arena, r.gate);
            out.append(g);
            var pad_n = 6 - g.len;
            while pad_n > 0 { out.push(' '); pad_n--; }
            out.push(' ');
            out.append(sp_get(cl.arena, r.id));
            out.append(": ");
            out.append(sp_get(cl.arena, r.title));
            out.append(" (");
            var first = true;
            for k in r.yes_start..r.yes_start + r.yes_len {
                if !first { out.append(" AND "); } first = false;
                out.append(sp_get(cl.arena, cl.operands[k]));
                out.append(" >= ");
                json::format_number(out, cl.thresh_yes);
            }
            for k in r.no_start..r.no_start + r.no_len {
                if !first { out.append(" AND "); } first = false;
                out.append(sp_get(cl.arena, cl.operands[k]));
                out.append(" <= ");
                json::format_number(out, cl.thresh_no);
            }
            out.append(")\n");
        }
        sys_exit(if write_output(out, output) { 0 } else { 2 });
    }

    if !eq_bytes(provider, "jev") && !eq_bytes(provider, "gemini") {
        write_stderr(str("error: unknown provider: ", provider, "\n"));
        sys_exit(2);
    }
    let key_env = if eq_bytes(provider, "gemini") { "GEMINI_API_KEY" } else { "TYPESAFE_API_KEY" };
    let url_env = if eq_bytes(provider, "gemini") { "GEMINI_API_URL" } else { "TYPESAFE_API_URL" };
    if api_key.len == 0 { let _ = env(key_env, api_key); }
    if url.len == 0 { let _ = env(url_env, url); }
    for sid in skip_rules {
        if !cl_has_rule(cl, sp_get(skip_buf, sid)) {
            write_stderr(str("error: unknown rule: ", sp_get(skip_buf, sid), "\n"));
            sys_exit(2);
        }
    }

    if eq_bytes(command, "cases") {
        if send_flag && api_key.len == 0 {
            write_stderr(str("error: ", key_env, " is not set. Set it, pass --api-key, or omit --send.\n"));
            sys_exit(2);
        }
        if cases_path.len == 0 { path_join(checklist_dir, "cases.json", cases_path); }
        var raw: u8[>..] = [];
        if !read_file(cases_path, raw) {
            write_stderr(str("error: cannot read ", cases_path, "\n"));
            sys_exit(2);
        }
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let jroot, jerr = json::parse(raw, doc, dec);
        guard jroot else {
            write_stderr(str("error: invalid cases JSON: ", jerr, "\n"));
            sys_exit(2);
        }
        if jerr.len > 0 {
            write_stderr(str("error: invalid cases JSON: ", jerr, "\n"));
            sys_exit(2);
        }
        var lines: u8[>..] = [];
        var passed: i64 = 0;
        var failed: i64 = 0;
        var matched: i64 = 0;

        var cn = jroot.first;
        while cn {
            var cid: u8[>..] = [];
            var tech: u8[>..] = [];
            let _ = json_str(json::member(cn, "id"), cid);
            let _ = json_str(json::member(cn, "technique"), tech);
            if filter.len > 0 && !contains_str(cid, filter) && !contains_str(tech, filter) {
                cn .= cn.next; continue;
            }
            matched++;
            var ab: u8[>..] = [];
            var active: Span[>..] = [];
            let rn_root = json::member(cn, "rules");
            if rn_root {
                var rn = rn_root.first;
                while rn {
                    var s: u8[>..] = [];
                    if json_str(rn, s) { active.push(sp_put(ab, s)); }
                    rn .= rn.next;
                }
            }
            var csb: u8[>..] = [];
            var cskip: Span[>..] = [];
            for r in cl.rules {
                let rid = sp_get(cl.arena, r.id);
                if !sp_contains(ab, active, rid) { cskip.push(sp_put(csb, rid)); }
            }
            let exp = json::member(cn, "expect");
            let sides = ["malicious", "safe"];
            for side in sides {
                var expected: u8[>..] = [];
                let _ = json_str(json::member(exp, side), expected);
                var b = SkillBundle {};
                b.root = sp_put(b.arena, cid);
                let files_node = json::member(cn, side);
                if files_node {
                    var fn_node = files_node.first;
                    while fn_node {
                        var norm: u8[>..] = [];
                        path_normalize_posix(fn_node.key, norm);
                        if eq_bytes(norm, "..") || starts_with(norm, "../") || (norm.len > 0 && norm[0] == '/') {
                            write_stderr(str("error: file path leaves the skill: ", fn_node.key, "\n"));
                            sys_exit(2);
                        }
                        match fn_node.val {
                            Str t => { push_decoded_entry(b, norm, t.s, t.s.len); },
                            Obj => {
                                var b64: u8[>..] = [];
                                var sym: u8[>..] = [];
                                if json_str(json::member(fn_node, "base64"), b64) {
                                    var dbytes: u8[>..] = [];
                                    let _ = base64::decode(dbytes, b64);
                                    push_decoded_entry(b, norm, dbytes, dbytes.len);
                                } else if json_str(json::member(fn_node, "symlink"), sym) {
                                    let psp = sp_put(b.arena, norm);
                                    let tsp = sp_put(b.arena, sym);
                                    b.entries.push(Entry { path: psp, kind: ENTRY_SYMLINK, target: tsp, escapes: escapes_skill(norm, sym) });
                                }
                            },
                            _ => {},
                        }
                        fn_node .= fn_node.next;
                    }
                }
                sort_bundle_entries(b);
                var res = SkillResult {};
                scan_bundle(b, cl, provider, model, send_flag, api_key, url, max_requests, csb, cskip, !no_redact, res);
                let actual = status_name(res.status);
                let ok = eq_bytes(actual, expected);
                if ok { passed++; } else { failed++; }
                lines.append(if ok { "PASS " } else { "FAIL " });
                lines.append(cid); lines.push(' '); lines.append(side);
                lines.append(": got "); lines.append(actual);
                lines.append(", expected "); lines.append(expected);
                if res.findings.len > 0 {
                    lines.append(" [");
                    for f, fi in res.findings {
                        if fi > 0 { lines.append(", "); }
                        lines.append(sp_get(res.arena, f.id));
                    }
                    lines.push(']');
                }
                let rerr = sp_get(res.arena, res.error);
                if rerr.len > 0 { lines.append(" ("); lines.append(rerr); lines.push(')'); }
                lines.push('\n');
            }
            cn .= cn.next;
        }
        if matched == 0 { write_stderr("No cases matched.\n"); sys_exit(1); }
        lines.append(str(passed, " passed, ", failed, " failed (", passed + failed, " checks, ", if send_flag { "with model" } else { "static only" }, ").\n"));
        let _ = write_output(lines, output);
        sys_exit(if failed > 0 { 1 } else { 0 });
    }

    // `scan` command
    if !eq_bytes(fail_on, "block") && !eq_bytes(fail_on, "review") && !eq_bytes(fail_on, "never") {
        write_stderr("error: --fail-on must be block, review or never\n"); sys_exit(2);
    }
    if !eq_bytes(fmt, "text") && !eq_bytes(fmt, "json") && !eq_bytes(fmt, "sarif") {
        write_stderr("error: --format must be text, json or sarif\n"); sys_exit(2);
    }
    let do_send = !no_send && !dump;

    var dir_buf: u8[>..] = [];
    var dirs: Span[>..] = [];
    if changed {
        var diff_out: u8[>..] = [];
        let rc1 = sys_git(root, "diff", "--name-only", base, "--", diff_out);
        if rc1 != 0 { write_stderr(str("error: git diff failed (exit ", rc1, ")\n")); sys_exit(2); }
        var untracked: u8[>..] = [];
        let rc2 = sys_git(root, "ls-files", "--others", "--exclude-standard", "", untracked);
        if rc2 != 0 { write_stderr(str("error: git ls-files failed (exit ", rc2, ")\n")); sys_exit(2); }
        var fb: u8[>..] = []; var fl: Span[>..] = [];
        sp_split_lines(fb, diff_out, fl);
        sp_split_lines(fb, untracked, fl);
        skills_for_changed_files(fb, fl, root, dir_buf, dirs);
    } else if positionals.len > 0 {
        for psp in positionals {
            let p = sp_get(pos_buf, psp);
            var abs: u8[>..] = [];
            path_resolve_abs(p, abs);
            if sys_is_file(abs) {
                if !eq_bytes(path_basename(abs), SKILL_FILE) {
                    write_stderr(str("error: not a ", SKILL_FILE, " file: ", p, "\n")); sys_exit(2);
                }
                sp_put_unique(dir_buf, dirs, path_dirname(abs));
            } else if sys_is_dir(abs) {
                walk_find_skills(abs, dir_buf, dirs);
            } else {
                write_stderr(str("error: not found: ", p, "\n")); sys_exit(2);
            }
        }
        sp_sort(dir_buf, dirs);
    } else {
        write_stderr("error: give a skill path, or use --changed\n"); sys_exit(2);
    }

    if dirs.len == 0 { write_stderr("No skills found.\n"); sys_exit(0); }
    if do_send && api_key.len == 0 {
        write_stderr(str("error: ", key_env, " is not set. Set it, pass --api-key, or use --no-send.\n"));
        sys_exit(2);
    }

    var out: u8[>..] = [];
    var sarif_results: u8[>..] = [];
    var sarif_first = true;
    var c_pass: i64 = 0; var c_review: i64 = 0; var c_block: i64 = 0; var c_error: i64 = 0;
    var threshold: i64 = 99;
    if eq_bytes(fail_on, "block") { threshold = STATUS_BLOCK; }
    else if eq_bytes(fail_on, "review") { threshold = STATUS_REVIEW; }
    var failed = false;

    if eq_bytes(fmt, "json") || dump { out.push('['); }
    var seen_any = false;
    var used_rule_buf: u8[>..] = [];
    var used_rules: Span[>..] = [];
    var any_sarif_err = false;

    for dsp in dirs {
        let dir = sp_get(dir_buf, dsp);
        var b = SkillBundle {};
        if !load_bundle_dir(dir, b) {
            write_stderr(str("error: cannot open skill folder: ", dir, "\n"));
            sys_exit(2);
        }
        var res = SkillResult {};
        scan_bundle(b, cl, provider, model, do_send, api_key, url, max_requests, skip_buf, skip_rules, !no_redact, res);
        if res.status == STATUS_PASS { c_pass++; }
        else if res.status == STATUS_REVIEW { c_review++; }
        else if res.status == STATUS_BLOCK { c_block++; }
        else { c_error++; }
        if res.status >= threshold { failed = true; }

        if dump {
            if seen_any { out.push(','); } seen_any = true;
            out.append("{\"skill\":"); json::format_string(out, sp_get(res.arena, res.skill));
            out.append(",\"name\":"); json::format_string(out, sp_get(res.arena, res.name));
            out.append(",\"request_count\":"); json::format_int(out, res.req_spans.len);
            out.push('}');
        } else if eq_bytes(fmt, "json") {
            if seen_any { out.push(','); } seen_any = true;
            append_result_json(res, out);
        } else if eq_bytes(fmt, "sarif") {
            for f in res.findings { sp_put_unique(used_rule_buf, used_rules, sp_get(res.arena, f.id)); }
            for u in res.unsure { sp_put_unique(used_rule_buf, used_rules, sp_get(res.arena, u.id)); }
            if sp_get(res.arena, res.error).len > 0 { any_sarif_err = true; }
            append_sarif_results(res, sarif_results, sarif_first);
        } else {
            append_result_text(res, out);
        }
    }

    if dump || eq_bytes(fmt, "json") {
        out.append("]\n");
    } else if eq_bytes(fmt, "sarif") {
        out.append("{\"$schema\":"); json::format_string(out, SARIF_SCHEMA);
        out.append(",\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"skill-md-security-scanner\",\"informationUri\":\"https://github.com/NMitchem/pinchbeck\",\"rules\":[");
        var first_r = true;
        for r in cl.rules {
            let rid = sp_get(cl.arena, r.id);
            if !sp_contains(used_rule_buf, used_rules, rid) { continue; }
            if !first_r { out.push(','); } first_r = false;
            out.append("{\"id\":"); json::format_string(out, rid);
            out.append(",\"name\":"); json::format_string(out, rid);
            out.append(",\"shortDescription\":{\"text\":"); json::format_string(out, sp_get(cl.arena, r.title));
            out.append("},\"defaultConfiguration\":{\"level\":"); json::format_string(out, if eq_bytes(sp_get(cl.arena, r.gate), "block") { "error" } else { "warning" });
            out.append("}}");
        }
        if any_sarif_err {
            if !first_r { out.push(','); }
            out.append("{\"id\":\"scanner_error\",\"name\":\"scanner_error\",\"shortDescription\":{\"text\":\"The scanner could not finish this skill\"},\"defaultConfiguration\":{\"level\":\"error\"}}");
        }
        out.append("]}},\"results\":[");
        out.append(sarif_results);
        out.append("]}]}\n");
    } else {
        out.append("Summary: "); format(out, dirs.len);
        out.append(" skill(s) — "); format(out, c_pass); out.append(" pass, ");
        format(out, c_review); out.append(" review, ");
        format(out, c_block); out.append(" block, ");
        format(out, c_error); out.append(" error.\n");
    }

    if !write_output(out, output) { sys_exit(2); }
    if c_error > 0 {
        write_stderr(str(c_error, " skill(s) could not be scanned (status: error).\n"));
        sys_exit(2);
    }
    sys_exit(if failed { 1 } else { 0 });
}

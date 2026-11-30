#!/usr/bin/env node
/**
 * Repository guard: blocks a commit or push that would publish personal data, local paths, a local time zone, a
 * secret, tool traces or wrong commit identities. Runs as the pre-commit, commit-msg and pre-push hooks
 * (.githooks) and as the Guard check in CI on every push and pull request.
 *
 *   node scripts/guard.mjs --staged             staged changes and the identity that will commit them
 *   node scripts/guard.mjs --message <file>     a commit message
 *   node scripts/guard.mjs --range <a>..<b>     every commit in a range: message, identities, dates, added lines
 *
 * Words that must not appear are compared by SHA-256 of each token, so this file does not repeat them.
 * Exit code 1 with the reason and location (never the matched secret) when something is blocked.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const EMAIL = "359529146+palisec-dev@users.noreply.github.com";
const NAMES = new Set(["Palisec", "palisec-dev"]);
const SELF = "scripts/guard.mjs";
const SKIP = [/^pnpm-lock\.yaml$/, /(^|\/)generated\//, /\.(png|jpe?g|gif|webp|ico|woff2?|ttf|wasm|pdf|mp4)$/i, /^packages\/policy-engine\/src\/wasm\.ts$/, /^packages\/policy-engine\/fixtures\/parity\.jsonl$/];

// SHA-256 prefixes (16 hex) of blocked tokens: personal names and handles, tool names, internal names.
const TOKENS = new Set([
  "bb1301a9f68783d8", "41dfb0f89d59e564", "e5697d2e0a7d75a7", "02f60458db3dd4fa", "caa915ff212f314b", "4a577ac3c017756a",
  "c857d09db23e6822", "c70eca6b0f88f44d", "0cfd508c127b5145", "57de4cf40144bdf7", "60965168ce762e94", "3ea125d0bff386e6",
  "b8d287a41f5b3293", "50b2676afbe30c83", "8b3ed8af70bd3b1d",
]);
// Tokens blocked only in new or changed lines (existing code may name them behind a feature flag).
const NEW_TOKENS = new Set(["a37535742105b016"]);

/** A case-insensitive pattern stored base64-encoded, so this file does not itself contain what it blocks. */
const rx = (b64) => new RegExp(Buffer.from(b64, "base64").toString("utf8"), "i");

const CONTENT = [
  [/[a-z]:[\\/]+users[\\/]+[a-z0-9._-]+/i, "a local Windows user path"],
  [/(?<![\w/])\/home\/(?!runner\b)[a-z][a-z0-9_-]+/, "a local home path"],
  [/(?<![\w.])\/Users\/[A-Za-z][A-Za-z0-9_-]+/, "a local home path"],
  [/\+05:?30\b/, "a local time-zone offset"],
  [/\bIST\b/, "a local time zone"],
  [rx("QXNpYVwvKEtvbGthdGF8Q2FsY3V0dGEpfEluZGlhIFN0YW5kYXJkIFRpbWU="), "a local time zone"],
  [rx("Y28tYXV0aG9yZWQtYnl8Z2VuZXJhdGVkICh3aXRofGJ5KSA="), "a tool attribution line"],
  [/[a-z0-9._%+-]+@(gmail|googlemail|yahoo|outlook|hotmail|icloud|proton|protonmail|live)\.[a-z]+/i, "a personal email address"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "a private key"],
  [/\bps_(live|test)_[0-9a-f]{20,}/, "a Palisec API key"],
  [/\b(sk|gsk|xai)-[A-Za-z0-9_-]{24,}/, "an API key"],
  [/\bghp_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}/, "a GitHub token"],
  [/\bphase[ -]?\d|\bhand-?off\b|\bfounders?\b|\bseniors?\b|send(ing)? back|go[- ]live after|proof[ _-]?pack/i, "a process word"],
];
const MESSAGE_ONLY = [[/\bbriefs?\b|\bapproved\b|\bowner'?s? (ok|note)\b/i, "a process word"]];
const PATHS = [
  [/(^|\/)\.env(\.|$)/, "an environment file"],
  [rx("KF58XC8pKFwuY3Vyc29yfFwuYWdlbnRzP3xcLmNvZGV4KShcL3wkKQ=="), "a tool folder"],
  [/^docs\/(?!erc\/|decisions\/)/, "an internal document"],
];

const git = (...a) => execFileSync("git", a, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
const problems = [];
const report = (where, why) => problems.push(`${where}: ${why}`);

function tokens(text) {
  const out = new Set();
  for (const t of text.toLowerCase().split(/[^a-z0-9.]+/)) {
    if (!t) continue;
    out.add(t);
    for (const p of t.split(".")) if (p) out.add(p);
  }
  return out;
}
const h = (t) => createHash("sha256").update(t).digest("hex").slice(0, 16);

function scanText(where, text, { message = false, added = false } = {}) {
  for (const [rx, why] of [...CONTENT, ...(message ? MESSAGE_ONLY : [])]) if (rx.test(text)) report(where, why);
  for (const t of tokens(text)) {
    const d = h(t);
    if (TOKENS.has(d) || ((added || message) && NEW_TOKENS.has(d))) report(where, "a blocked name");
  }
}

function scanPath(path) {
  for (const [rx, why] of PATHS) if (rx.test(path)) report(path, why);
  for (const t of tokens(path)) if (TOKENS.has(h(t))) report(path, "a blocked name in a file name");
}

/** Added lines of a unified diff, per file. */
function scanDiff(diff, label) {
  let file = null;
  let line = 0;
  for (const l of diff.split("\n")) {
    if (l.startsWith("+++ ")) {
      file = l.startsWith("+++ b/") ? l.slice(6) : null;
      if (file) scanPath(file);
      continue;
    }
    if (l.startsWith("@@")) {
      line = Number(/\+(\d+)/.exec(l)?.[1] ?? 0) - 1;
      continue;
    }
    if (!file || file === SELF || SKIP.some((rx) => rx.test(file))) continue;
    if (l.startsWith("+")) {
      line++;
      scanText(`${label}${file}:${line}`, l.slice(1), { added: true });
    } else if (!l.startsWith("-")) line++;
  }
}

function scanIdentity(where, name, email, offset) {
  if (email !== EMAIL) report(where, "commits must use the palisec-dev no-reply address");
  if (!NAMES.has(name)) report(where, "commits must use the Palisec name");
  if (offset !== "+0000") report(where, `dates must be UTC (+0000), found ${offset}`);
}

const ident = (v) => {
  const m = /^(.*) <([^>]*)> \d+ ([+-]\d{4})$/.exec(git("var", v).trim());
  return m ? { name: m[1], email: m[2], offset: m[3] } : { name: "", email: "", offset: "?" };
};

const [mode, arg] = process.argv.slice(2);
if (mode === "--staged") {
  for (const v of ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"]) {
    const i = ident(v);
    scanIdentity(v === "GIT_AUTHOR_IDENT" ? "author" : "committer", i.name, i.email, i.offset);
  }
  if (git("config", "--get", "commit.gpgsign").trim() !== "true") report("config", "commit signing must be on (commit.gpgsign)");
  scanDiff(git("diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"), "");
} else if (mode === "--message") {
  const text = readFileSync(arg, "utf8").split("\n").filter((l) => !l.startsWith("#")).join("\n");
  scanText("commit message", text, { message: true });
} else if (mode === "--range") {
  const [a, b] = arg.split("..");
  const base = /^0+$/.test(a) ? null : a;
  const list = git("rev-list", "--reverse", base ? `${base}..${b}` : b, ...(base ? [] : ["--max-count=200"])).split("\n").filter(Boolean);
  for (const c of list) {
    const [an, ae, ad, cn, ce, cd] = git("show", "-s", "--format=%an%x00%ae%x00%ai%x00%cn%x00%ce%x00%ci", c).trim().split("\0");
    const short = c.slice(0, 8);
    // GitHub's own merge commits for pull requests are not created by this repository's flow; they are refused too.
    scanIdentity(`${short} author`, an, ae, ad.slice(-5));
    scanIdentity(`${short} committer`, cn, ce, cd.slice(-5));
    scanText(`${short} message`, git("show", "-s", "--format=%B", c), { message: true });
    scanDiff(git("show", "--format=", "--unified=0", "--no-color", "--no-ext-diff", c), `${short} `);
  }
  if (process.env.GUARD_SIGNATURES === "1")
    for (const c of list) if (!["G", "U"].includes(git("show", "-s", "--format=%G?", c).trim())) report(c.slice(0, 8), "commit is not signed");
} else if (mode === "--tree") {
  // Every tracked file at the checked-out commit, whole contents (not only the lines a commit adds): no name from the
  // blocked lists may appear anywhere, including inside zip and gzip archives the repository serves.
  const blocked = (text) => [...tokens(text)].some((t) => { const d = h(t); return TOKENS.has(d) || NEW_TOKENS.has(d); });
  for (const f of git("ls-files", "-z").split("\0").filter(Boolean)) {
    if (f === SELF) continue;
    for (const t of tokens(f)) if (TOKENS.has(h(t)) || NEW_TOKENS.has(h(t))) report(f, "a blocked name in a file name");
    let data;
    try { data = readFileSync(f); } catch { continue; }
    let text = data.toString("utf8");
    if (/\.(whl|zip)$/i.test(f)) text = execFileSync("unzip", ["-p", f], { encoding: "latin1", maxBuffer: 256 * 1024 * 1024 });
    else if (/\.(tgz|gz)$/i.test(f)) text = execFileSync("tar", ["-xzOf", f], { encoding: "latin1", maxBuffer: 256 * 1024 * 1024 });
    if (blocked(text)) report(f, "a blocked name in the file contents");
  }
} else {
  console.error("usage: guard.mjs --staged | --message <file> | --range <a>..<b> | --tree");
  process.exit(2);
}

if (problems.length) {
  console.error(`Blocked (${problems.length}):\n` + [...new Set(problems)].slice(0, 50).map((p) => `  ${p}`).join("\n"));
  console.error("Fix the content; never bypass the guard.");
  process.exit(1);
}
console.log("guard: ok");

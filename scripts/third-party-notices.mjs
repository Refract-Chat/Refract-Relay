// Lists the third-party code a build ships, with each licence's text, for the
// apps' "Third-party licences" view and the server image. MIT, BSD and Apache
// all require their notices to travel with copies of the code.
//
//   node scripts/third-party-notices.mjs <packageDir> <out.json> [--extra <extras.json>]...
// Use - for out.json to return JSON on stdout (for the development server).
//
// Walks the package's production dependencies (dependencies and
// optionalDependencies, recursively, as Node resolves them), so dev tools that
// never reach a build are left out. Optional dependencies that weren't
// installed, such as another platform's binaries, are skipped.
//
// An extras file lists what npm doesn't know about (fonts, native addons,
// binaries built in the Dockerfile): [{ name, version?, license, url, author?, file?, text? }],
// where `file` is the licence text, relative to the extras file, or `text` gives
// it inline. Without a version, an extra fills in the text of an installed
// package of that name, or is listed unversioned when none is installed.
//
// Output: { packages: [{ name, version, license, url, author, text }], texts: [string] },
// where `text` indexes `texts` (or is null), so the many identical licences are
// stored once. There is no timestamp, so an unchanged tree writes the same file.
import { readFileSync, readdirSync, existsSync, mkdirSync, writeFileSync, realpathSync } from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const extras = [];
const positional = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--extra") extras.push(args[++i]);
  else positional.push(args[i]);
}
const [packageDir, outFile] = positional;
if (!packageDir || !outFile || extras.some((extra) => !extra)) {
  console.error("usage: third-party-notices.mjs <packageDir> <out.json> [--extra <extras.json>]...");
  process.exit(1);
}

const root = path.resolve(packageDir);
// first-party packages are covered by the project's own licences
const FIRST_PARTY = /^@refract-chat\//;
const LICENCE_FILE = /^(licen[cs]e|copying|notice)([.-].*)?$/i;

function readJson(file) {
  return JSON.parse(readFileSync(file, "utf8"));
}

/** the SPDX expression, from either the current field or the old `licenses` array */
function licenceOf(manifest) {
  let licence = manifest.license ?? manifest.licenses;
  if (Array.isArray(licence)) licence = licence.map((entry) => entry?.type ?? entry).join(" OR ");
  if (licence && typeof licence === "object") licence = licence.type;
  return typeof licence === "string" && licence ? licence : "UNKNOWN";
}

function urlOf(manifest) {
  let repository = manifest.repository;
  if (repository && typeof repository === "object") repository = repository.url;
  if (typeof repository === "string" && repository) {
    // github:user/repo and plain user/repo shorthands
    if (/^[\w.-]+\/[\w.-]+$/.test(repository)) return `https://github.com/${repository}`;
    repository = repository.replace(/^github:/, "https://github.com/");
    return repository
      .replace(/^git\+/, "")
      .replace(/^git:\/\//, "https://")
      .replace(/\.git$/, "");
  }
  return typeof manifest.homepage === "string" ? manifest.homepage : null;
}

/** who to credit when a package ships no licence file of its own */
function authorOf(manifest) {
  const author = manifest.author;
  if (typeof author === "string") return author.replace(/\s*[<(].*$/, "") || null;
  return typeof author?.name === "string" ? author.name : null;
}

function licenceText(dir) {
  const files = readdirSync(dir)
    .filter((file) => LICENCE_FILE.test(file))
    .sort();
  const texts = files.map((file) => readFileSync(path.join(dir, file), "utf8").trim()).filter(Boolean);
  return texts.length ? texts.join("\n\n") : null;
}

/** where Node would find `name` from `fromDir`: the nearest node_modules up to the package root */
function resolvePackage(name, fromDir) {
  let dir = fromDir;
  for (;;) {
    const candidate = path.join(dir, "node_modules", name);
    if (existsSync(path.join(candidate, "package.json"))) return candidate;
    if (dir === root) return null;
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

const found = new Map();
const seenDirs = new Set();

function visit(manifest, dir) {
  const required = Object.keys(manifest.dependencies ?? {});
  const optional = Object.keys(manifest.optionalDependencies ?? {});
  for (const name of [...required, ...optional]) {
    const depDir = resolvePackage(name, dir);
    if (!depDir) {
      if (!optional.includes(name))
        console.warn(`third-party-notices: ${name} (needed by ${manifest.name}) is not installed`);
      continue;
    }
    const real = realpathSync(depDir);
    if (seenDirs.has(real)) continue;
    seenDirs.add(real);

    const dep = readJson(path.join(depDir, "package.json"));
    const key = `${dep.name}@${dep.version}`;
    // the SDK isn't listed, but what it depends on ships too
    if (!FIRST_PARTY.test(dep.name) && !found.has(key)) {
      found.set(key, {
        name: dep.name,
        version: dep.version,
        license: licenceOf(dep),
        url: urlOf(dep),
        author: authorOf(dep),
        text: licenceText(depDir),
      });
    }
    visit(dep, depDir);
  }
}

visit(readJson(path.join(root, "package.json")), root);

for (const extrasFile of extras) {
  const extrasPath = path.resolve(extrasFile);
  for (const extra of readJson(extrasPath)) {
    const text = extra.file
      ? readFileSync(path.resolve(path.dirname(extrasPath), extra.file), "utf8").trim()
      : (extra.text ?? null);

    // no version: fill in an npm package that ships without its licence text,
    // whichever version is installed, so an upgrade doesn't leave a stale entry
    if (!extra.version) {
      const installed = [...found.values()].filter((entry) => entry.name === extra.name);
      for (const entry of installed) entry.text = text ?? entry.text;
      if (installed.length) continue;
    }

    found.set(`${extra.name}@${extra.version ?? ""}`, {
      name: extra.name,
      version: extra.version ?? "",
      license: extra.license,
      url: extra.url ?? null,
      author: extra.author ?? null,
      text,
    });
  }
}

const texts = [];
const textIndex = new Map();
const packages = [...found.values()]
  .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
  .map(({ text, ...entry }) => {
    if (text === null) return { ...entry, text: null };
    if (!textIndex.has(text)) {
      textIndex.set(text, texts.length);
      texts.push(text);
    }
    return { ...entry, text: textIndex.get(text) };
  });

const json = JSON.stringify({ packages, texts }) + "\n";
if (outFile === "-") {
  process.stdout.write(json);
} else {
  mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
  writeFileSync(outFile, json);
  console.log(`third-party-notices: ${packages.length} packages, ${texts.length} licence texts -> ${outFile}`);
}

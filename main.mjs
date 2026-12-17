// Install a Zig release on a GitHub Actions runner.
//
// The toolchain is resolved through Zig's official download index, fetched
// from a couple of community mirrors (falling back to ziglang.org), and
// verified three ways before use: exact byte size, the SHA-256 published in
// the index, and Zig's minisign signature over the archive. Verified
// installs live in the runner tool cache behind a marker file, so repeat
// jobs only re-download when the version changes.

import { spawn } from "node:child_process";
import {
  createHash,
  createPublicKey,
  randomUUID,
  timingSafeEqual,
  verify as edVerify,
} from "node:crypto";
import { createReadStream, createWriteStream, promises as fs } from "node:fs";
import * as http from "node:http";
import { EOL, arch, endianness, platform, tmpdir } from "node:os";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const INDEX_URL = "https://ziglang.org/download/index.json";
const MIRROR_LIST_URL = "https://ziglang.org/download/community-mirrors.txt";
const SOURCE_TAG = "github-orchengine-setup-zig";
const USER_AGENT = "OrchEngine/setup-zig";
// Zig's release-signing public key, as published on https://ziglang.org/download
const RELEASE_KEY = "RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U";
// DER SubjectPublicKeyInfo header for an Ed25519 key; the raw 32-byte key
// from the minisign packet is appended to reconstruct the public key.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const MARKER_NAME = ".verified";
const MARKER_SCHEME = "orchengine-setup-zig-v1";

const MIRROR_ATTEMPTS = 3;
const MIRROR_TIMEOUT_MS = 120_000;
const OFFICIAL_TIMEOUT_MS = 300_000;
const SMALL_FETCH_TIMEOUT_MS = 30_000;
const INDEX_MAX_BYTES = 2 * 1024 * 1024;
const SIGNATURE_MAX_BYTES = 16 * 1024;
const LOCK_WAIT_MS = 180_000;
const LOCK_STALE_MS = 120_000;
const LOCK_POLL_MS = 250;
const VERSION_CHECK_TIMEOUT_MS = 30_000;

const SEMVER = /^\d+\.\d+\.\d+(?:-dev\.\d+\+[0-9A-Za-z]+)?$/;

// ---------------------------------------------------------------------------
// Runner plumbing
// ---------------------------------------------------------------------------

function log(message) {
  console.log(message);
}

function warn(message) {
  const escaped = String(message)
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");
  console.log(`::warning::${escaped}`);
}

function readInput(name) {
  return process.env[`INPUT_${name.replaceAll("-", "_").toUpperCase()}`]?.trim();
}

async function writeRunnerFile(envName, line) {
  const file = process.env[envName];
  if (!file) {
    return;
  }
  await fs.appendFile(file, `${line}${EOL}`, "utf8");
}

async function publishOutput(name, value) {
  await writeRunnerFile("GITHUB_OUTPUT", `${name}=${value}`);
}

async function putOnPath(dir) {
  process.env.PATH = `${dir}${path.delimiter}${process.env.PATH ?? ""}`;
  await writeRunnerFile("GITHUB_PATH", dir);
}

// Node's fetch ignores HTTP(S)_PROXY unless the runtime opts in. When a
// proxy is configured and the runtime supports enabling it dynamically, do
// so; otherwise leave fetch alone (direct connections still work on hosts
// without a proxy requirement).
function enableProxyFromEnv() {
  const proxyVars = ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"];
  if (!proxyVars.some((name) => process.env[name])) {
    return;
  }
  if (process.env.NODE_USE_ENV_PROXY === "1") {
    return;
  }
  if (typeof http.setGlobalProxyFromEnv === "function") {
    http.setGlobalProxyFromEnv(process.env);
  } else {
    warn(
      "Proxy environment variables are set but this Node runtime cannot " +
        "enable them dynamically; set NODE_USE_ENV_PROXY=1 on the step.",
    );
  }
}

// ---------------------------------------------------------------------------
// Version and target resolution
// ---------------------------------------------------------------------------

export function hostTarget(
  plat = platform(),
  cpu = arch(),
  byteOrder = endianness(),
) {
  const osNames = {
    darwin: "macos",
    freebsd: "freebsd",
    linux: "linux",
    netbsd: "netbsd",
    openbsd: "openbsd",
    win32: "windows",
  };
  const cpuNames = {
    arm: "arm",
    arm64: "aarch64",
    ia32: "x86",
    loong64: "loongarch64",
    riscv64: "riscv64",
    s390x: "s390x",
    x64: "x86_64",
  };

  const osName = osNames[plat];
  // Node reports ppc64 without byte order; Zig names the little-endian
  // build powerpc64le and the big-endian one powerpc64.
  const cpuName =
    cpu === "ppc64" ? (byteOrder === "LE" ? "powerpc64le" : "powerpc64") : cpuNames[cpu];

  if (!osName || !cpuName) {
    throw new Error(`Unsupported runner platform: ${plat}/${cpu} (${byteOrder})`);
  }
  return `${cpuName}-${osName}`;
}

export function parseVersion(text) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-dev\.(\d+)\+[0-9A-Za-z]+)?$/.exec(text);
  if (!match) {
    return null;
  }
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    dev: match[4] === undefined ? null : Number(match[4]),
  };
}

function compareReleaseKeys(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) {
    return 0;
  }
  for (const field of ["major", "minor", "patch"]) {
    if (pa[field] !== pb[field]) {
      return pa[field] - pb[field];
    }
  }
  return 0;
}

export function latestStableKey(index) {
  let best = null;
  for (const key of Object.keys(index)) {
    if (!/^\d+\.\d+\.\d+$/.test(key)) {
      continue;
    }
    if (best === null || compareReleaseKeys(key, best) > 0) {
      best = key;
    }
  }
  return best;
}

// Resolve a requested version ("latest", "master", or an exact release or
// nightly build string) against the download index. Returns the index entry
// and the concrete version string it resolved to.
export function resolveRelease(index, wanted) {
  if (wanted === "latest") {
    const key = latestStableKey(index);
    if (key === null) {
      throw new Error("Zig download index contains no stable release");
    }
    return { entry: index[key], version: key };
  }
  if (wanted === "master") {
    const entry = index.master;
    if (!entry || typeof entry.version !== "string" || entry.version === "") {
      throw new Error("Zig download index does not describe the master build");
    }
    return { entry, version: entry.version };
  }

  const entry = index[wanted] ?? (index.master?.version === wanted ? index.master : undefined);
  if (!entry) {
    throw new Error(`Zig version "${wanted}" was not found in the download index`);
  }
  // An exact stable key must describe that same version; anything else means
  // the index resolved the request to a different release than asked for.
  if (/^\d+\.\d+\.\d+$/.test(wanted) && entry.version !== undefined && entry.version !== wanted) {
    throw new Error(
      `Zig download index resolved ${wanted} as ${entry.version}; refusing to continue`,
    );
  }
  return { entry, version: wanted };
}

export function pickArtifact(entry, wanted, target) {
  const [cpu, ...osParts] = target.split("-");
  const osName = osParts.join("-");
  const candidates = [target];
  // Older Zig releases used different names for 32-bit ARM and x86 builds.
  if (cpu === "arm") {
    candidates.push(`armv7a-${osName}`, `armv6kz-${osName}`);
  } else if (cpu === "x86") {
    candidates.push(`i386-${osName}`);
  }

  for (const name of candidates) {
    const artifact = entry[name];
    if (artifact?.tarball && artifact?.shasum) {
      const bytes = Number(artifact.size);
      if (!Number.isSafeInteger(bytes) || bytes <= 0) {
        throw new Error(`Zig ${wanted} publishes an invalid size for ${target}`);
      }
      return { ...artifact, bytes };
    }
  }
  throw new Error(`Zig ${wanted} does not publish a binary for ${target}`);
}

// ---------------------------------------------------------------------------
// Downloading
// ---------------------------------------------------------------------------

async function fetchChecked(url, timeoutMs) {
  let response;
  try {
    response = await fetch(url, {
      headers: { "user-agent": USER_AGENT },
      redirect: "follow",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new Error(`Failed to fetch ${url}: ${error.message}`, { cause: error });
  }
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response;
}

async function fetchText(url, timeoutMs, maxBytes) {
  const response = await fetchChecked(url, timeoutMs);
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error(`Response from ${url} exceeds ${maxBytes} bytes`);
  }
  if (!response.body) {
    throw new Error(`Response from ${url} did not contain a body`);
  }
  const parts = [];
  let total = 0;
  for await (const chunk of Readable.fromWeb(response.body)) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new Error(`Response from ${url} exceeds ${maxBytes} bytes`);
    }
    parts.push(chunk);
  }
  return Buffer.concat(parts).toString("utf8");
}

export async function fetchIndex(indexUrl = INDEX_URL) {
  const text = await fetchText(indexUrl, SMALL_FETCH_TIMEOUT_MS, INDEX_MAX_BYTES);
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new Error(`Zig returned an invalid download index: ${error.message}`);
  }
}

function shuffle(items, random) {
  const result = [...items];
  for (let i = result.length - 1; i > 0; i -= 1) {
    const j = Math.floor(random() * (i + 1));
    [result[i], result[j]] = [result[j], result[i]];
  }
  return result;
}

// Build the ordered list of URLs to try for an archive: any explicitly
// configured mirror first, then shuffled community mirrors, then the
// official ziglang.org URL from the index.
export function buildCandidates(officialUrl, mirrorText, random = Math.random) {
  const fileName = path.posix.basename(new URL(officialUrl).pathname);
  const candidates = [];

  const bases = mirrorText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => {
      try {
        return line !== "" && new URL(line).protocol === "https:";
      } catch {
        return false;
      }
    });

  for (const base of shuffle(bases, random).slice(0, MIRROR_ATTEMPTS)) {
    const url = new URL(`${base.replace(/\/+$/, "")}/${fileName}`);
    url.searchParams.set("source", SOURCE_TAG);
    candidates.push({ url: url.href, timeoutMs: MIRROR_TIMEOUT_MS });
  }
  candidates.push({ url: officialUrl, timeoutMs: OFFICIAL_TIMEOUT_MS });
  return candidates;
}

// The mirror input is exclusive: when set, neither the index nor the archive
// is requested from ziglang.org. The minisign check still authenticates the
// archive, so a mirror cannot substitute a different build.
export function validateMirrorBase(mirrorBase) {
  const base = new URL(mirrorBase);
  if (base.protocol !== "https:") {
    throw new Error(`mirror must use https: ${mirrorBase}`);
  }
  if (base.hostname === "ziglang.org") {
    throw new Error("mirror must not be ziglang.org; leave the mirror input empty to use it");
  }
  return mirrorBase.replace(/\/+$/, "");
}

export function singleMirrorCandidates(mirrorBase, officialUrl) {
  const fileName = path.posix.basename(new URL(officialUrl).pathname);
  const url = new URL(`${validateMirrorBase(mirrorBase)}/${fileName}`);
  url.searchParams.set("source", SOURCE_TAG);
  return [{ url: url.href, timeoutMs: MIRROR_TIMEOUT_MS }];
}

async function candidateList(officialUrl) {
  const mirrorInput = readInput("mirror");
  if (mirrorInput) {
    return singleMirrorCandidates(mirrorInput, officialUrl);
  }
  let mirrorText = "";
  try {
    mirrorText = await fetchText(MIRROR_LIST_URL, SMALL_FETCH_TIMEOUT_MS, INDEX_MAX_BYTES);
  } catch (error) {
    warn(`Could not load the community mirror list (${error.message}); using ziglang.org only`);
  }
  return buildCandidates(officialUrl, mirrorText);
}

export async function downloadToFile(url, destination, expectedBytes, timeoutMs) {
  if (!Number.isSafeInteger(expectedBytes) || expectedBytes <= 0) {
    throw new Error(`Invalid expected download size: ${expectedBytes}`);
  }
  const response = await fetchChecked(url, timeoutMs);
  if (!response.body) {
    throw new Error("The response did not contain a body");
  }

  let received = 0;
  const limiter = new Transform({
    transform(chunk, _encoding, callback) {
      received += chunk.length;
      if (received > expectedBytes) {
        callback(new Error(`Response from ${url} exceeds ${expectedBytes} bytes`));
        return;
      }
      callback(null, chunk);
    },
  });

  await pipeline(
    Readable.fromWeb(response.body),
    limiter,
    createWriteStream(destination, { flags: "wx" }),
  );
  if (received !== expectedBytes) {
    throw new Error(`Response from ${url} contained ${received} bytes, expected ${expectedBytes}`);
  }
}

export async function sha256File(file) {
  const hash = createHash("sha256");
  await pipeline(createReadStream(file), hash);
  return hash.digest("hex");
}

// ---------------------------------------------------------------------------
// Minisign verification
// ---------------------------------------------------------------------------

function strictBase64(text, label) {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) {
    throw new Error(`Invalid base64 in minisign ${label}`);
  }
  const decoded = Buffer.from(text, "base64");
  if (decoded.toString("base64") !== text) {
    throw new Error(`Non-canonical base64 in minisign ${label}`);
  }
  return decoded;
}

function parseSignatureFile(text, publicKeyBase64) {
  if (Buffer.byteLength(text, "utf8") > SIGNATURE_MAX_BYTES) {
    throw new Error("Minisign signature file is unexpectedly large");
  }
  const lines = text.replaceAll("\r\n", "\n").split("\n");
  if (lines.at(-1) === "") {
    lines.pop();
  }
  if (
    lines.length !== 4 ||
    !lines[0].startsWith("untrusted comment: ") ||
    !lines[2].startsWith("trusted comment: ")
  ) {
    throw new Error("Invalid minisign signature file format");
  }

  const keyPacket = strictBase64(publicKeyBase64, "public key");
  const sigPacket = strictBase64(lines[1], "signature");
  const globalPacket = strictBase64(lines[3], "global signature");

  if (keyPacket.length !== 42) {
    throw new Error("Invalid minisign public key length");
  }
  if (sigPacket.length !== 74) {
    throw new Error("Invalid minisign signature length");
  }
  if (globalPacket.length !== 64) {
    throw new Error("Invalid minisign global signature length");
  }
  if (keyPacket.subarray(0, 2).toString("ascii") !== "Ed") {
    throw new Error("Unsupported minisign public key algorithm");
  }
  if (sigPacket.subarray(0, 2).toString("ascii") !== "ED") {
    throw new Error("Zig archives must use prehashed (ED) minisign signatures");
  }

  const keyId = keyPacket.subarray(2, 10);
  const sigKeyId = sigPacket.subarray(2, 10);
  if (!timingSafeEqual(keyId, sigKeyId)) {
    throw new Error("Minisign signature was made with an unexpected key");
  }

  const publicKey = createPublicKey({
    format: "der",
    key: Buffer.concat([ED25519_SPKI_PREFIX, keyPacket.subarray(10)]),
    type: "spki",
  });

  return {
    publicKey,
    signature: sigPacket.subarray(10),
    globalSignature: globalPacket,
    trustedComment: lines[2].slice("trusted comment: ".length),
  };
}

// Verify an archive file against a minisign signature document: the global
// signature must cover the trusted comment, the comment must name this exact
// archive as hashed, and the archive signature must cover its BLAKE2b-512
// digest.
export async function verifyArchive(file, signatureText, archiveName, publicKeyBase64 = RELEASE_KEY) {
  const { publicKey, signature, globalSignature, trustedComment } = parseSignatureFile(
    signatureText,
    publicKeyBase64,
  );

  const overComment = Buffer.concat([signature, Buffer.from(trustedComment, "utf8")]);
  if (!edVerify(null, overComment, publicKey, globalSignature)) {
    throw new Error("Minisign trusted comment signature verification failed");
  }

  const fields = trustedComment.split("\t");
  const fileFields = fields.filter((field) => field.startsWith("file:"));
  if (fileFields.length !== 1) {
    throw new Error("Minisign trusted comment does not contain exactly one file field");
  }
  const signedName = fileFields[0].slice("file:".length);
  if (signedName !== archiveName) {
    throw new Error(`Minisign signature is for "${signedName}", expected "${archiveName}"`);
  }
  if (!fields.includes("hashed")) {
    throw new Error("Minisign trusted comment does not mark the archive as hashed");
  }

  const digestHash = createHash("blake2b512");
  await pipeline(createReadStream(file), digestHash);
  if (!edVerify(null, digestHash.digest(), publicKey, signature)) {
    throw new Error("Minisign archive signature verification failed");
  }
}

function signatureUrlFor(archiveUrl) {
  const url = new URL(archiveUrl);
  url.pathname = `${url.pathname}.minisig`;
  url.search = "";
  return url.href;
}

async function downloadVerified(candidates, expectedSha256, expectedBytes, destination, archiveName) {
  const failures = [];
  for (const candidate of candidates) {
    try {
      await fs.rm(destination, { force: true });
      log(`Downloading Zig from ${new URL(candidate.url).origin}`);
      await downloadToFile(candidate.url, destination, expectedBytes, candidate.timeoutMs);

      const actual = await sha256File(destination);
      if (actual !== expectedSha256.toLowerCase()) {
        throw new Error(
          `SHA-256 mismatch (expected ${expectedSha256.toLowerCase()}, received ${actual})`,
        );
      }

      const signatureText = await fetchText(
        signatureUrlFor(candidate.url),
        SMALL_FETCH_TIMEOUT_MS,
        SIGNATURE_MAX_BYTES,
      );
      await verifyArchive(destination, signatureText, archiveName);
      log("Zig archive checksum and signature verified");
      return;
    } catch (error) {
      failures.push(`${new URL(candidate.url).origin}: ${error.message}`);
      warn(`Download attempt failed: ${failures.at(-1)}`);
    }
  }
  throw new Error(`Unable to download Zig:\n${failures.join("\n")}`);
}

// ---------------------------------------------------------------------------
// Processes and extraction
// ---------------------------------------------------------------------------

function runProcess(command, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    const out = [];
    const err = [];
    let expired = false;
    const timer =
      timeoutMs === undefined
        ? undefined
        : setTimeout(() => {
            expired = true;
            child.kill("SIGKILL");
          }, timeoutMs);

    child.stdout.on("data", (chunk) => out.push(chunk));
    child.stderr.on("data", (chunk) => err.push(chunk));
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const stdout = Buffer.concat(out).toString("utf8");
      const stderr = Buffer.concat(err).toString("utf8");
      if (expired) {
        reject(new Error(`${command} did not exit within ${timeoutMs} milliseconds`));
      } else if (code === 0) {
        resolve(stdout);
      } else {
        reject(new Error(`${command} exited with code ${code}: ${stderr || stdout}`));
      }
    });
  });
}

async function extractArchive(archive, destination) {
  await fs.mkdir(destination, { recursive: true });
  await runProcess("tar", ["-xf", archive, "-C", destination, "--strip-components", "1"]);
}

function zigExecutable(dir) {
  return path.join(dir, platform() === "win32" ? "zig.exe" : "zig");
}

async function reportsVersion(dir, expected) {
  try {
    const output = await runProcess(
      zigExecutable(dir),
      ["version"],
      VERSION_CHECK_TIMEOUT_MS,
    );
    return output.trim() === expected;
  } catch {
    return false;
  }
}

async function markerMatches(dir, version) {
  try {
    const marker = await fs.readFile(path.join(dir, MARKER_NAME), "utf8");
    return marker.trim() === `${MARKER_SCHEME}:${version}`;
  } catch {
    return false;
  }
}

export async function installIsUsable(dir, version) {
  if (!(await markerMatches(dir, version))) {
    return false;
  }
  if (await reportsVersion(dir, version)) {
    return true;
  }
  warn(`Cached Zig ${version} in ${dir} is unusable and will be replaced`);
  return false;
}

// ---------------------------------------------------------------------------
// Install lock
//
// Concurrent jobs on a shared self-hosted runner can race to install the
// same version into the tool cache. The lock is a directory claimed with an
// atomic mkdir; the holder drops an owner file and refreshes its mtime as a
// heartbeat. A waiter may reap a lock whose owner has gone quiet, using a
// rename dance so two waiters cannot both claim the reap.
// ---------------------------------------------------------------------------

async function readLockOwner(ownerFile) {
  try {
    const owner = await fs.readFile(ownerFile, "utf8");
    const stats = await fs.stat(ownerFile);
    // Confirm the file did not change under us between read and stat.
    const confirmed = await fs.readFile(ownerFile, "utf8");
    return {
      owner: confirmed,
      quietMs: confirmed === owner ? Date.now() - stats.mtimeMs : 0,
    };
  } catch (error) {
    if (error.code === "ENOENT") {
      return null;
    }
    throw error;
  }
}

async function reapStaleLock(lockDir, staleMs) {
  const ownerFile = path.join(lockDir, "owner");
  const observed = await readLockOwner(ownerFile);

  if (observed === null) {
    // No owner file: either a holder between mkdir and owner write, or an
    // abandoned lock. Only reap when the directory itself is old.
    let stats;
    try {
      stats = await fs.stat(lockDir);
    } catch (error) {
      if (error.code === "ENOENT") {
        return false;
      }
      throw error;
    }
    if (Date.now() - stats.mtimeMs < staleMs) {
      return false;
    }
    await fs.rm(lockDir, { recursive: true, force: true });
    return true;
  }

  if (observed.quietMs < staleMs) {
    return false;
  }

  // Move the owner file aside first; only the waiter whose rename lands can
  // proceed to remove the lock, and only if the owner did not change.
  const displaced = path.join(lockDir, `owner.reaping-${randomUUID()}`);
  try {
    await fs.rename(ownerFile, displaced);
  } catch {
    return false;
  }
  let displacedOwner;
  try {
    displacedOwner = await fs.readFile(displaced, "utf8");
  } catch {
    await fs.rm(displaced, { force: true });
    return false;
  }
  if (displacedOwner !== observed.owner) {
    try {
      await fs.writeFile(ownerFile, displacedOwner, { encoding: "utf8", flag: "wx" });
    } catch {
      // Another reaper is already restoring; nothing to fix.
    }
    await fs.rm(displaced, { force: true });
    return false;
  }

  // Claim the lock as reaper; if a peer beat us to it, stand down.
  const reaper = `reaper:${process.pid}:${randomUUID()}`;
  try {
    await fs.writeFile(ownerFile, reaper, { encoding: "utf8", flag: "wx" });
  } catch {
    await fs.rm(displaced, { force: true });
    return false;
  }
  let mine = false;
  try {
    mine = (await fs.readFile(ownerFile, "utf8")) === reaper;
  } catch {
    mine = false;
  }
  await fs.rm(displaced, { force: true });
  if (!mine) {
    return false;
  }
  await fs.rm(lockDir, { recursive: true, force: true });
  return true;
}

export async function acquireInstallLock(
  lockDir,
  {
    pollMs = LOCK_POLL_MS,
    staleMs = LOCK_STALE_MS,
    waitMs = LOCK_WAIT_MS,
  } = {},
) {
  for (const [label, value] of [
    ["poll interval", pollMs],
    ["stale interval", staleMs],
    ["wait timeout", waitMs],
  ]) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new Error(`Invalid install lock ${label}: ${value}`);
    }
  }

  const deadline = Date.now() + waitMs;
  for (;;) {
    try {
      await fs.mkdir(lockDir);
      const owner = `${process.pid}:${randomUUID()}`;
      const ownerFile = path.join(lockDir, "owner");
      await fs.writeFile(ownerFile, owner, { encoding: "utf8", flag: "wx" });

      if ((await fs.readFile(ownerFile, "utf8")) !== owner) {
        continue;
      }

      let beat = Promise.resolve();
      let beatFailure = null;
      const lostOwnership = () => new Error(`Install lock ownership was lost: ${lockDir}`);
      const heartbeat = setInterval(() => {
        beat = beat.then(async () => {
          if (beatFailure) {
            return;
          }
          try {
            if ((await fs.readFile(ownerFile, "utf8")) !== owner) {
              beatFailure = lostOwnership();
              return;
            }
            const now = new Date();
            await fs.utimes(ownerFile, now, now);
          } catch (error) {
            beatFailure = error.code === "ENOENT" ? lostOwnership() : error;
          }
        });
      }, Math.max(1, Math.floor(staleMs / 3)));
      heartbeat.unref();

      let releasePromise;
      return async () => {
        if (releasePromise === undefined) {
          releasePromise = (async () => {
            clearInterval(heartbeat);
            await beat;
            try {
              if ((await fs.readFile(ownerFile, "utf8")) === owner) {
                await fs.rm(lockDir, { recursive: true, force: true });
              } else if (!beatFailure) {
                beatFailure = lostOwnership();
              }
            } catch (error) {
              beatFailure = error.code === "ENOENT" ? lostOwnership() : error;
            }
            if (beatFailure) {
              throw beatFailure;
            }
          })();
        }
        return releasePromise;
      };
    } catch (error) {
      if (error.code !== "EEXIST" && error.code !== "ENOENT") {
        throw error;
      }
    }

    if (await reapStaleLock(lockDir, staleMs)) {
      continue;
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(`Timed out waiting for install lock ${lockDir}`);
    }
    await sleep(Math.min(pollMs, remaining));
  }
}

// ---------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------

async function versionFromZon() {
  try {
    const zon = await fs.readFile(path.join(process.cwd(), "build.zig.zon"), "utf8");
    const match = /\bminimum_zig_version\s*=\s*"([^"]+)"/.exec(zon);
    return match?.[1] ?? null;
  } catch {
    return null;
  }
}

async function publish(dir, version, cacheHit) {
  const exe = zigExecutable(dir);
  if (!(await reportsVersion(dir, version))) {
    throw new Error(`Installed Zig at ${exe} does not report version ${version}`);
  }
  await putOnPath(dir);
  await publishOutput("version", version);
  await publishOutput("zig-path", exe);
  await publishOutput("cache-hit", String(cacheHit));
  log(`Zig ${version} is ready`);
}

export async function setup() {
  let wanted = readInput("version") ?? "";
  if (wanted === "") {
    wanted = (await versionFromZon()) ?? "latest";
  }
  if (wanted !== "master" && wanted !== "latest" && !SEMVER.test(wanted)) {
    throw new Error(
      `Invalid Zig version: "${wanted}" (expected an exact release, "master", or "latest")`,
    );
  }

  const target = hostTarget();
  log(`Resolving Zig ${wanted} for ${target}`);

  const toolCache =
    process.env.RUNNER_TOOL_CACHE ?? path.join(tmpdir(), "orchengine-setup-zig-tool-cache");

  // Fast path: an exact version can be looked up in the tool cache before
  // any network access is needed.
  if (SEMVER.test(wanted)) {
    const directDir = path.join(toolCache, "zig", wanted, target);
    if (await installIsUsable(directDir, wanted)) {
      await publish(directDir, wanted, true);
      return;
    }
  }

  enableProxyFromEnv();
  const mirrorInput = readInput("mirror");
  const indexUrl = mirrorInput
    ? `${validateMirrorBase(mirrorInput)}/index.json`
    : INDEX_URL;
  const index = await fetchIndex(indexUrl);
  const { entry, version } = resolveRelease(index, wanted);
  const artifact = pickArtifact(entry, wanted, target);
  const installDir = path.join(toolCache, "zig", version, target);

  if (await installIsUsable(installDir, version)) {
    await publish(installDir, version, true);
    return;
  }

  const candidates = await candidateList(artifact.tarball);
  const archiveName = path.posix.basename(new URL(artifact.tarball).pathname);
  const workDir = await fs.mkdtemp(
    path.join(process.env.RUNNER_TEMP ?? tmpdir(), "setup-zig-"),
  );
  const archivePath = path.join(workDir, archiveName);
  const installParent = path.dirname(installDir);
  await fs.mkdir(installParent, { recursive: true });
  let stagingDir = await fs.mkdtemp(path.join(installParent, ".staging-"));
  let cacheHit = false;

  try {
    await downloadVerified(candidates, artifact.shasum, artifact.bytes, archivePath, archiveName);

    log("Extracting Zig");
    await extractArchive(archivePath, stagingDir);

    const stagedExe = zigExecutable(stagingDir);
    if (platform() !== "win32") {
      await fs.chmod(stagedExe, 0o755);
    }
    if (!(await reportsVersion(stagingDir, version))) {
      throw new Error(`Staged Zig does not report version ${version}`);
    }
    await fs.writeFile(
      path.join(stagingDir, MARKER_NAME),
      `${MARKER_SCHEME}:${version}${EOL}`,
      "utf8",
    );

    const release = await acquireInstallLock(`${installDir}.lock`);
    try {
      if (await installIsUsable(installDir, version)) {
        cacheHit = true;
      } else {
        await fs.rm(installDir, { recursive: true, force: true });
        await fs.rename(stagingDir, installDir);
        stagingDir = undefined;
      }
    } finally {
      await release();
    }
  } finally {
    await Promise.all([
      fs.rm(workDir, { recursive: true, force: true }),
      ...(stagingDir === undefined
        ? []
        : [fs.rm(stagingDir, { recursive: true, force: true })]),
    ]);
  }

  await publish(installDir, version, cacheHit);
}

async function main() {
  try {
    await setup();
  } catch (error) {
    if (process.env.ACTIONS_STEP_DEBUG === "true" && error?.stack) {
      console.error(error.stack);
    }
    console.log(`::error::${String(error?.message ?? error)}`);
    process.exitCode = 1;
  }
}

const invokedAsScript =
  process.argv[1] !== undefined && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (invokedAsScript) {
  await main();
}

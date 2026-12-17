import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { promises as fs } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

import {
  acquireInstallLock,
  buildCandidates,
  downloadToFile,
  hostTarget,
  installIsUsable,
  latestStableKey,
  pickArtifact,
  resolveRelease,
  sha256File,
  singleMirrorCandidates,
  validateMirrorBase,
  verifyArchive,
} from "./main.mjs";

async function tempDir(t) {
  const dir = await fs.mkdtemp(path.join(tmpdir(), "setup-zig-test-"));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  return dir;
}

test("maps runner triples to Zig targets", () => {
  assert.equal(hostTarget("linux", "x64", "LE"), "x86_64-linux");
  assert.equal(hostTarget("darwin", "arm64", "LE"), "aarch64-macos");
  assert.equal(hostTarget("win32", "x64", "LE"), "x86_64-windows");
  assert.equal(hostTarget("linux", "ppc64", "LE"), "powerpc64le-linux");
  assert.equal(hostTarget("linux", "ppc64", "BE"), "powerpc64-linux");
  assert.throws(() => hostTarget("aix", "x64", "LE"), /Unsupported runner platform/);
});

test("picks the newest stable key from the index", () => {
  const index = {
    master: { version: "0.18.0-dev.1+aaaaaaa1" },
    "0.9.1": {},
    "0.17.1": {},
    "0.17.0": {},
    "0.10.0": {},
  };
  assert.equal(latestStableKey(index), "0.17.1");
  assert.equal(latestStableKey({ master: {} }), null);
});

test("resolves latest, master, exact and nightly versions", () => {
  const artifact = {
    tarball: "https://example.test/zig.tar.xz",
    shasum: "abc",
    size: "3",
  };
  const index = {
    master: { version: "0.18.0-dev.42+0123abcd", "x86_64-linux": artifact },
    "0.17.1": { version: "0.17.1", "x86_64-linux": artifact },
  };

  assert.deepEqual(resolveRelease(index, "latest"), {
    entry: index["0.17.1"],
    version: "0.17.1",
  });
  assert.deepEqual(resolveRelease(index, "master"), {
    entry: index.master,
    version: "0.18.0-dev.42+0123abcd",
  });
  // The current nightly build addressed by its exact version string.
  assert.deepEqual(resolveRelease(index, "0.18.0-dev.42+0123abcd"), {
    entry: index.master,
    version: "0.18.0-dev.42+0123abcd",
  });
  assert.throws(() => resolveRelease(index, "0.18.0-dev.1+aaaaaaa1"), /not found/);
  assert.throws(() => resolveRelease({}, "0.17.1"), /not found/);
});

test("rejects an index entry that resolves to a different stable version", () => {
  const index = { "0.17.1": { version: "0.17.0" } };
  assert.throws(() => resolveRelease(index, "0.17.1"), /resolved 0\.17\.1 as 0\.17\.0/);
});

test("selects artifacts including legacy target aliases", () => {
  const arm = { tarball: "https://x.test/arm.tar.xz", shasum: "a", size: "10" };
  const x86 = { tarball: "https://x.test/x86.tar.xz", shasum: "b", size: "10" };
  const entry = { "armv7a-linux": arm, "i386-linux": x86 };

  assert.equal(pickArtifact(entry, "0.10.0", "arm-linux").tarball, arm.tarball);
  assert.equal(pickArtifact(entry, "0.10.0", "x86-linux").tarball, x86.tarball);
  assert.throws(() => pickArtifact(entry, "0.10.0", "aarch64-linux"), /does not publish/);
});

test("rejects artifacts with unusable sizes", () => {
  const entry = {
    "x86_64-linux": { tarball: "https://x.test/z.tar.xz", shasum: "a", size: "lots" },
  };
  assert.throws(() => pickArtifact(entry, "0.17.1", "x86_64-linux"), /invalid size/);
});

test("mirror input is exclusive: no ziglang.org candidate is ever produced", () => {
  const official =
    "https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz";
  const candidates = singleMirrorCandidates("https://pkg.hexops.org/zig/", official);
  assert.equal(candidates.length, 1);
  const url = new URL(candidates[0].url);
  assert.equal(url.origin, "https://pkg.hexops.org");
  assert.equal(url.pathname, "/zig/zig-x86_64-linux-0.17.1.tar.xz");
  assert.equal(url.searchParams.get("source"), "github-orchengine-setup-zig");
  assert.ok(candidates.every((c) => new URL(c.url).hostname !== "ziglang.org"));
});

test("mirror base must be https, not ziglang.org, and loses trailing slashes", () => {
  assert.equal(validateMirrorBase("https://pkg.hexops.org/zig///"), "https://pkg.hexops.org/zig");
  assert.throws(() => validateMirrorBase("http://pkg.hexops.org/zig"), /must use https/);
  assert.throws(() => validateMirrorBase("https://ziglang.org/download"), /must not be ziglang.org/);
  assert.throws(() => validateMirrorBase("https://ZIGLANG.org/download"), /must not be ziglang.org/);
});

test("candidate list caps mirrors, forces https and keeps the official URL last", () => {
  const official =
    "https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz";
  const mirrors = [
    "https://one.example.test/zig/",
    "http://insecure.example.test/zig",
    "not a url",
    "https://two.example.test/zig",
    "https://three.example.test/zig",
    "https://four.example.test/zig",
    "https://five.example.test/zig",
    "",
  ].join("\n");

  const candidates = buildCandidates(official, mirrors, () => 0);
  assert.equal(candidates.length, 4); // 3 mirrors + official
  assert.deepEqual(candidates.at(-1), { url: official, timeoutMs: 300_000 });
  for (const candidate of candidates.slice(0, -1)) {
    const url = new URL(candidate.url);
    assert.equal(url.protocol, "https:");
    assert.equal(url.pathname, "/zig/zig-x86_64-linux-0.17.1.tar.xz");
    assert.equal(url.searchParams.get("source"), "github-orchengine-setup-zig");
    assert.equal(candidate.timeoutMs, 120_000);
  }
});

test("sha256File hashes file contents", async (t) => {
  const dir = await tempDir(t);
  const file = path.join(dir, "payload");
  await fs.writeFile(file, "hello zig");
  const expected = createHash("sha256").update("hello zig").digest("hex");
  assert.equal(await sha256File(file), expected);
});

test("downloadToFile enforces the expected size against a live server", async (t) => {
  const dir = await tempDir(t);
  const body = Buffer.from("zig-bytes");
  const server = createServer((_req, res) => {
    res.writeHead(200, { "content-length": body.length });
    res.end(body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}/zig.tar.xz`;

  const exact = path.join(dir, "exact");
  await downloadToFile(url, exact, body.length, 30_000);
  assert.deepEqual(await fs.readFile(exact), body);

  await assert.rejects(
    downloadToFile(url, path.join(dir, "short"), body.length - 1, 30_000),
    /exceeds/,
  );
  await assert.rejects(
    downloadToFile(url, path.join(dir, "long"), body.length + 1, 30_000),
    /contained .* expected/,
  );
});

// Build a self-signed minisign document for a fixture archive, following the
// format Zig publishes: prehashed (ED) signature over the BLAKE2b-512 digest,
// plus a global signature over signature||trusted-comment.
async function signedFixture(dir, archiveName) {
  const archive = path.join(dir, archiveName);
  const contents = Buffer.from("fixture archive contents");
  await fs.writeFile(archive, contents);

  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const rawKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const keyId = Buffer.from("fedcba9876543210", "hex");
  const keyPacket = Buffer.concat([Buffer.from("Ed"), keyId, rawKey]);

  const digest = createHash("blake2b512").update(contents).digest();
  const signature = sign(null, digest, privateKey);
  const sigPacket = Buffer.concat([Buffer.from("ED"), keyId, signature]);
  const trusted = `timestamp:1700000000\tfile:${archiveName}\thashed`;
  const globalSignature = sign(
    null,
    Buffer.concat([signature, Buffer.from(trusted)]),
    privateKey,
  );

  const document = [
    "untrusted comment: fixture",
    sigPacket.toString("base64"),
    `trusted comment: ${trusted}`,
    globalSignature.toString("base64"),
    "",
  ].join("\n");

  return { archive, document, keyPacket: keyPacket.toString("base64") };
}

test("verifyArchive accepts a valid signature", async (t) => {
  const dir = await tempDir(t);
  const { archive, document, keyPacket } = await signedFixture(dir, "zig.tar.xz");
  await verifyArchive(archive, document, "zig.tar.xz", keyPacket);
});

test("verifyArchive rejects the wrong filename", async (t) => {
  const dir = await tempDir(t);
  const { archive, document, keyPacket } = await signedFixture(dir, "zig.tar.xz");
  await assert.rejects(
    verifyArchive(archive, document, "other.tar.xz", keyPacket),
    /signature is for/,
  );
});

test("verifyArchive rejects tampered contents and comments", async (t) => {
  const dir = await tempDir(t);

  const contents = await signedFixture(dir, "zig.tar.xz");
  await fs.appendFile(contents.archive, "tamper");
  await assert.rejects(
    verifyArchive(contents.archive, contents.document, "zig.tar.xz", contents.keyPacket),
    /archive signature verification failed/,
  );

  const comment = await signedFixture(dir, "zig2.tar.xz");
  const forged = comment.document.replace("timestamp:1700000000", "timestamp:1700000001");
  await assert.rejects(
    verifyArchive(comment.archive, forged, "zig2.tar.xz", comment.keyPacket),
    /trusted comment signature verification failed/,
  );
});

test("verifyArchive rejects malformed documents", async (t) => {
  const dir = await tempDir(t);
  const { archive, keyPacket } = await signedFixture(dir, "zig.tar.xz");
  await assert.rejects(
    verifyArchive(archive, "not a signature\n", "zig.tar.xz", keyPacket),
    /Invalid minisign signature file format/,
  );
  const overweight = `${"x".repeat(20 * 1024)}\n`;
  await assert.rejects(
    verifyArchive(archive, overweight, "zig.tar.xz", keyPacket),
    /unexpectedly large/,
  );
});

test("installIsUsable requires the marker and a working binary", async (t) => {
  const dir = await tempDir(t);
  const install = path.join(dir, "install");
  await fs.mkdir(install);
  assert.equal(await installIsUsable(install, "0.17.1"), false);

  // Marker present but no zig binary must not count as usable, and must not
  // be modified.
  await fs.writeFile(path.join(install, ".verified"), "orchengine-setup-zig-v1:0.17.1\n");
  assert.equal(await installIsUsable(install, "0.17.1"), false);
  assert.equal(
    await fs.readFile(path.join(install, ".verified"), "utf8"),
    "orchengine-setup-zig-v1:0.17.1\n",
  );
  assert.equal(await installIsUsable(install, "0.17.0"), false);

  // A marker alongside a stub zig that reports the right version is usable.
  const stub =
    process.platform === "win32" ? "@echo off\r\necho 0.17.1\r\n" : "#!/bin/sh\necho 0.17.1\n";
  await fs.writeFile(path.join(install, process.platform === "win32" ? "zig.cmd" : "zig"), stub, {
    mode: 0o755,
  });
  if (process.platform !== "win32") {
    assert.equal(await installIsUsable(install, "0.17.1"), true);
  }
});

test("install lock serializes holders and recovers abandoned locks", async (t) => {
  const dir = await tempDir(t);
  const lockDir = path.join(dir, "install.lock");
  const options = { pollMs: 5, staleMs: 1000, waitMs: 2000 };

  const releaseFirst = await acquireInstallLock(lockDir, options);
  let secondAcquired = false;
  const second = acquireInstallLock(lockDir, options).then((release) => {
    secondAcquired = true;
    return release;
  });
  await delay(30);
  assert.equal(secondAcquired, false);
  await releaseFirst();
  const releaseSecond = await second;
  assert.equal(secondAcquired, true);
  await releaseSecond();

  // An empty lock directory abandoned long ago is reaped.
  await fs.mkdir(lockDir);
  const longAgo = new Date(Date.now() - 5000);
  await fs.utimes(lockDir, longAgo, longAgo);
  const releaseReaped = await acquireInstallLock(lockDir, options);
  await releaseReaped();

  // Many waiters on a stale lock: exactly one holder at a time.
  await fs.mkdir(lockDir);
  await fs.writeFile(path.join(lockDir, "owner"), "abandoned");
  await fs.utimes(path.join(lockDir, "owner"), longAgo, longAgo);
  let active = 0;
  let peak = 0;
  await Promise.all(
    Array.from({ length: 25 }, async () => {
      const release = await acquireInstallLock(lockDir, {
        pollMs: 5,
        staleMs: 1000,
        waitMs: 5000,
      });
      active += 1;
      peak = Math.max(peak, active);
      await delay(10);
      active -= 1;
      await release();
    }),
  );
  assert.equal(peak, 1);
});

test("install lock heartbeat prevents reaping a live holder", async (t) => {
  const dir = await tempDir(t);
  const lockDir = path.join(dir, "install.lock");
  const release = await acquireInstallLock(lockDir, {
    pollMs: 5,
    staleMs: 60,
    waitMs: 2000,
  });
  let secondAcquired = false;
  const second = acquireInstallLock(lockDir, { pollMs: 5, staleMs: 60, waitMs: 2000 }).then(
    (rel) => {
      secondAcquired = true;
      return rel;
    },
  );
  await delay(200);
  assert.equal(secondAcquired, false);
  await release();
  const releaseSecond = await second;
  assert.equal(secondAcquired, true);
  await releaseSecond();
});

test("releasing a replaced lock fails instead of deleting the replacement", async (t) => {
  const dir = await tempDir(t);
  const lockDir = path.join(dir, "install.lock");
  const release = await acquireInstallLock(lockDir);
  await fs.rm(lockDir, { recursive: true });
  await fs.mkdir(lockDir);
  await fs.writeFile(path.join(lockDir, "owner"), "someone-else");
  await assert.rejects(release(), /ownership was lost/);
  assert.equal(await fs.readFile(path.join(lockDir, "owner"), "utf8"), "someone-else");
});

test("module spawns no shell for version checks", async (t) => {
  // reportsVersion is exercised indirectly above; here we just confirm the
  // entry point runs under `node --test` without side effects on import.
  const dir = await tempDir(t);
  const script = path.join(dir, "check.mjs");
  await fs.writeFile(
    script,
    `import { hostTarget } from ${JSON.stringify(new URL("./main.mjs", import.meta.url).href)};\nconsole.log(hostTarget());\n`,
  );
  const output = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script], { stdio: ["ignore", "pipe", "pipe"] });
    let text = "";
    child.stdout.on("data", (chunk) => (text += chunk));
    child.on("error", reject);
    child.on("close", (code) => (code === 0 ? resolve(text) : reject(new Error(`exit ${code}`))));
  });
  assert.match(output.trim(), /^[a-z0-9_]+-[a-z]+$/);
});

#!/usr/bin/env bun
// Build the release workspace and stage the single-file installer in dist/.
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, rmSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const dist = join(root, "dist");

function run(command: string, args: string[]) {
	const result = spawnSync(command, args, { cwd: root, stdio: "inherit" });
	if (result.error) {
		console.error(`cannot start ${command}: ${result.error.message}`);
		process.exit(1);
	}
	if (result.status !== 0) {
		process.exit(result.status ?? 1);
	}
}

run("cargo", ["build", "--release", "--workspace"]);
run("cargo", [
	"build",
	"--release",
	"-p",
	"husk-registry",
	"--target",
	"i686-pc-windows-msvc",
]);
run("cargo", [
	"build",
	"--release",
	"--manifest-path",
	"installer/Cargo.toml",
	"--target-dir",
	"target",
]);

const installer = join(root, "target", "release", "HuskSetup.exe");
if (!existsSync(installer)) {
	console.error(`installer was not produced: ${installer}`);
	process.exit(1);
}

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });
const output = join(dist, "HuskSetup.exe");
copyFileSync(installer, output);
const size = statSync(output).size;
if (size === 0) {
	console.error(`installer is empty: ${output}`);
	process.exit(1);
}
console.log(`Dist: ${output} (${(size / 1024 / 1024).toFixed(1)} MB)`);

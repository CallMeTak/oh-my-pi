import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { executeBash } from "../../src/exec/bash-executor";
import { execCommand } from "../../src/exec/exec";
import { SandboxRuntime } from "../../src/sandbox/runtime";

describe.skipIf(process.platform !== "win32")("WSL2 + Bubblewrap (wsl-bwrap) live integration", () => {
	let workspaceDir: string;

	beforeEach(() => {
		workspaceDir = fs.mkdtempSync(path.join(os.tmpdir(), "omp-wsl-bwrap-live-"));
		fs.writeFileSync(path.join(workspaceDir, "hello.txt"), "hello-from-host\n");
		fs.mkdirSync(path.join(workspaceDir, "subdir"), { recursive: true });
	});

	afterEach(() => {
		fs.rmSync(workspaceDir, { recursive: true, force: true });
	});

	it(
		"isolates filesystem (/workspace only, no /mnt/c or /mnt/z), strips secrets, and tracks cwd",
		async () => {
			const runtime = await SandboxRuntime.create({
			backendId: "wsl-bwrap",
			config: {
				cwd: workspaceDir,
				additionalDirectories: [],
				network: "allow",
				workspaceMode: "direct",
				autoApprove: true,
				wslDistro: "Ubuntu",
			},
		});

		await SandboxRuntime.withRuntime(runtime, async () => {
			// 1. Verify /workspace sees the project file and can write inside /workspace
			const res1 = await executeBash("cat /workspace/hello.txt && echo 'written-in-sandbox' > /workspace/created.txt", {
				cwd: workspaceDir,
				env: {
					ANTHROPIC_API_KEY: "sk-ant-should-not-leak",
					SAFE_BUILD_VAR: "visible-123",
				},
			});
			expect(res1.exitCode).toBe(0);
			expect(res1.output).toContain("hello-from-host");
			expect(fs.readFileSync(path.join(workspaceDir, "created.txt"), "utf-8").trim()).toBe("written-in-sandbox");

			// 2. Verify /mnt/c and /mnt/z do NOT exist inside the bwrap mount namespace
			const res2 = await executeBash("ls /mnt/c /mnt/z 2>&1 || echo 'HOST_DRIVES_HIDDEN'", {
				cwd: workspaceDir,
			});
			expect(res2.output).toContain("HOST_DRIVES_HIDDEN");

			// 3. Verify secret env vars are stripped while safe vars remain
			const res3 = await executeBash("printf 'KEY=%s SAFE=%s' \"${ANTHROPIC_API_KEY:-none}\" \"${SAFE_BUILD_VAR:-none}\"", {
				cwd: workspaceDir,
				env: {
					ANTHROPIC_API_KEY: "sk-ant-should-not-leak",
					SAFE_BUILD_VAR: "visible-123",
				},
			});
			expect(res3.exitCode).toBe(0);
			expect(res3.output).toContain("KEY=none SAFE=visible-123");

			// 4. Verify cd updates workingDir back to the host path
			const res4 = await executeBash("cd subdir", {
				cwd: workspaceDir,
			});
			expect(res4.exitCode).toBe(0);
			expect(res4.workingDir).toBe(path.join(workspaceDir, "subdir"));

			// 5. Verify execCommand also routes through the sandbox
			const res5 = await execCommand("pwd", [], workspaceDir);
			expect(res5.code).toBe(0);
			expect(res5.stdout.trim()).toBe("/workspace");
		});
	},
	30_000,
);

	it(
		"blocks writes inside the sandbox when workspaceMode is 'ro'",
		async () => {
			const runtime = await SandboxRuntime.create({
			backendId: "wsl-bwrap",
			config: {
				cwd: workspaceDir,
				additionalDirectories: [],
				network: "none",
				workspaceMode: "ro",
				autoApprove: true,
				wslDistro: "Ubuntu",
			},
		});

		await SandboxRuntime.withRuntime(runtime, async () => {
			const res = await executeBash("touch /workspace/should-fail.txt", {
				cwd: workspaceDir,
			});
			expect(res.exitCode).not.toBe(0);
			expect(fs.existsSync(path.join(workspaceDir, "should-fail.txt"))).toBe(false);
		});
	},
	30_000,
);
});

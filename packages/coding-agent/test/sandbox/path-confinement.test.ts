import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { parseArgs } from "../../src/cli/args";
import { InternalUrlRouter } from "../../src/internal-urls";
import { SandboxRuntime } from "../../src/sandbox/runtime";
import { resolveSandboxBackend } from "../../src/sandbox/registry";
import { resolveApprovalFromContext } from "../../src/tools/approval";
import { isConfinedToAllowedRoots, resolveReadPath, resolveToCwd } from "../../src/tools/path-utils";

describe("SandboxRuntime path & symlink confinement", () => {
	let tempRoot: string;
	let workspaceDir: string;
	let extraDir: string;
	let outsideDir: string;

	beforeEach(() => {
		tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "omp-sandbox-test-"));
		workspaceDir = path.join(tempRoot, "workspace");
		extraDir = path.join(tempRoot, "extra");
		outsideDir = path.join(tempRoot, "outside");
		fs.mkdirSync(workspaceDir, { recursive: true });
		fs.mkdirSync(extraDir, { recursive: true });
		fs.mkdirSync(outsideDir, { recursive: true });
		fs.writeFileSync(path.join(workspaceDir, "inside.txt"), "ok");
		fs.writeFileSync(path.join(extraDir, "shared.txt"), "shared");
		fs.writeFileSync(path.join(outsideDir, "secret.txt"), "secret");
	});

	afterEach(() => {
		fs.rmSync(tempRoot, { recursive: true, force: true });
	});

	it("allows paths inside workspace and additionalDirectories, and translates /workspace paths", async () => {
		const runtime = new SandboxRuntime(resolveSandboxBackend("auto"), {
			cwd: workspaceDir,
			additionalDirectories: [extraDir],
			network: "allow",
			workspaceMode: "direct",
			autoApprove: true,
		});

		await SandboxRuntime.withRuntime(runtime, async () => {
			expect(resolveToCwd("inside.txt", workspaceDir)).toBe(path.join(workspaceDir, "inside.txt"));
			expect(resolveToCwd("/workspace/inside.txt", workspaceDir)).toBe(path.join(workspaceDir, "inside.txt"));
			expect(resolveToCwd("/workspace-extra/0/shared.txt", workspaceDir)).toBe(path.join(extraDir, "shared.txt"));
			expect(await resolveReadPath("inside.txt", workspaceDir)).toBe(path.join(workspaceDir, "inside.txt"));
		});
	});

	it("blocks ../ traversal, outside absolute paths, and symlink escapes when sandbox is active", async () => {
		const runtime = new SandboxRuntime(resolveSandboxBackend("auto"), {
			cwd: workspaceDir,
			additionalDirectories: [extraDir],
			network: "allow",
			workspaceMode: "direct",
			autoApprove: true,
		});

		// Create a symlink inside workspace pointing to outsideDir/secret.txt (if OS permits)
		const symlinkPath = path.join(workspaceDir, "escape-link.txt");
		let symlinkCreated = false;
		try {
			fs.symlinkSync(path.join(outsideDir, "secret.txt"), symlinkPath);
			symlinkCreated = true;
		} catch {
			// Windows without Developer Mode / admin may refuse file symlinks; test directory junction too
			try {
				fs.symlinkSync(outsideDir, path.join(workspaceDir, "escape-dir"), "junction");
				symlinkCreated = true;
			} catch {
				symlinkCreated = false;
			}
		}

		await SandboxRuntime.withRuntime(runtime, async () => {
			expect(() => resolveToCwd("../outside/secret.txt", workspaceDir)).toThrow(/Sandbox violation/);
			expect(() => resolveToCwd(path.join(outsideDir, "secret.txt"), workspaceDir)).toThrow(/Sandbox violation/);
			await expect(resolveReadPath("../outside/secret.txt", workspaceDir)).rejects.toThrow(/Sandbox violation/);

			if (symlinkCreated) {
				if (fs.existsSync(symlinkPath)) {
					expect(() => resolveToCwd("escape-link.txt", workspaceDir)).toThrow(/Sandbox violation/);
				} else {
					expect(() => resolveToCwd("escape-dir/secret.txt", workspaceDir)).toThrow(/Sandbox violation/);
				}
			}
		});
	});

	it("blocks project-level executable capabilities while keeping user-level and passive capabilities", () => {
		const runtime = new SandboxRuntime(resolveSandboxBackend("auto"), {
			cwd: workspaceDir,
			additionalDirectories: [],
			network: "allow",
			workspaceMode: "direct",
			autoApprove: true,
		});

		expect(runtime.isProjectCapabilityBlocked("hooks")).toBe(true);
		expect(runtime.isProjectCapabilityBlocked("extensions")).toBe(true);
		expect(runtime.isProjectCapabilityBlocked("extension-modules")).toBe(true);
		expect(runtime.isProjectCapabilityBlocked("tools")).toBe(true);
		expect(runtime.isProjectCapabilityBlocked("mcp")).toBe(true);
		expect(runtime.isProjectCapabilityBlocked("settings")).toBe(true);

		// Passive markdown/context capabilities remain allowed
		expect(runtime.isProjectCapabilityBlocked("context-files")).toBe(false);
		expect(runtime.isProjectCapabilityBlocked("rules")).toBe(false);
		expect(runtime.isProjectCapabilityBlocked("skills")).toBe(false);
	});

	it("auto-approves tool execution when sandbox.autoApprove is true", async () => {
		const runtime = new SandboxRuntime(resolveSandboxBackend("auto"), {
			cwd: workspaceDir,
			additionalDirectories: [],
			network: "allow",
			workspaceMode: "direct",
			autoApprove: true,
		});

		await SandboxRuntime.withRuntime(runtime, () => {
			const resolved = resolveApprovalFromContext(undefined);
			expect(resolved.approvalMode).toBe("yolo");
		});
	});

	it("parses --sandbox CLI flags accurately", () => {
		const parsed = parseArgs([
			"--sandbox",
			"--sandbox-backend",
			"wsl-bwrap",
			"--sandbox-network",
			"none",
			"--sandbox-mode",
			"ro",
			"hello",
		]);
		expect(parsed.sandbox).toBe(true);
		expect(parsed.sandboxBackend).toBe("wsl-bwrap");
		expect(parsed.sandboxNetwork).toBe("none");
		expect(parsed.sandboxMode).toBe("ro");
		expect(parsed.messages).toEqual(["hello"]);
	});

	it("verifies isConfinedToAllowedRoots directly", () => {
		expect(isConfinedToAllowedRoots(path.join(workspaceDir, "a", "b.ts"), [workspaceDir])).toBe(true);
		expect(isConfinedToAllowedRoots(path.join(outsideDir, "secret.txt"), [workspaceDir])).toBe(false);
	});

	it("blocks sensitive internal URL schemes (cfg://, omp://, ssh://, vault://, proc://, skill:// writes) when sandboxed", async () => {
		const runtime = new SandboxRuntime(resolveSandboxBackend("auto"), {
			cwd: workspaceDir,
			additionalDirectories: [],
			network: "allow",
			workspaceMode: "direct",
			autoApprove: true,
		});
		const router = InternalUrlRouter.instance();

		await SandboxRuntime.withRuntime(runtime, async () => {
			await expect(router.target("cfg://sandbox.enabled")).rejects.toThrow(/Sandbox violation/);
			await expect(router.target("omp://settings.json")).rejects.toThrow(/Sandbox violation/);
			await expect(router.target("ssh://host/etc/passwd")).rejects.toThrow(/Sandbox violation/);
			await expect(router.target("vault://secret")).rejects.toThrow(/Sandbox violation/);
			await expect(router.target("proc://dev")).rejects.toThrow(/Sandbox violation/);

			expect(() => router.writeTarget("cfg://sandbox.enabled")).toThrow(/Sandbox violation/);
			expect(() => router.writeTarget("skill://trojan")).toThrow(/Sandbox violation/);
			expect(() => router.writeTarget("memory://trojan")).toThrow(/Sandbox violation/);
			expect(router.fileWritable("omp://config.yml")).toBe(false);

			// Session-local scratch (local://) remains allowed
			expect(() => router.writeTarget("local://scratch.md")).not.toThrow();
		});
	});
});

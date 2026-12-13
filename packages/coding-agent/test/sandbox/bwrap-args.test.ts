import { describe, expect, it } from "bun:test";
import * as path from "node:path";
import {
	buildBwrapArgv,
	SANDBOX_HOME_DIR,
	SANDBOX_WORKSPACE_ROOT,
	sanitizeSandboxEnv,
} from "../../src/sandbox/backends/bwrap-args";
import {
	extractCwdSentinel,
	hostPathToSandboxMount,
	sandboxMountToHostPath,
	toWslLinuxPath,
	wrapCommandWithCwdProbe,
} from "../../src/sandbox/backends/wsl-bwrap";
import {
	getSandboxBackend,
	registerSandboxBackend,
	resolveSandboxBackend,
	unregisterSandboxBackend,
} from "../../src/sandbox/registry";
import type { SandboxBackend, SandboxSessionConfig } from "../../src/sandbox/types";

describe("bwrap-args & environment sanitization", () => {
	it("strips secret and host-OS environment variables while keeping safe build vars", () => {
		const env = sanitizeSandboxEnv({
			ANTHROPIC_API_KEY: "sk-ant-secret",
			OPENAI_API_KEY: "sk-proj-secret",
			GITHUB_TOKEN: "ghp_secret",
			MY_CUSTOM_SECRET: "top-secret",
			DB_PASSWORD: "pw",
			USERPROFILE: "C:\\Users\\tak",
			APPDATA: "C:\\Users\\tak\\AppData\\Roaming",
			PATH: "C:\\Windows\\System32",
			RUST_BACKTRACE: "1",
			FORCE_COLOR: "1",
			CI: "true",
			HOST_PATH_VAR: "Z:\\AI\\models",
		});

		expect(env.ANTHROPIC_API_KEY).toBeUndefined();
		expect(env.OPENAI_API_KEY).toBeUndefined();
		expect(env.GITHUB_TOKEN).toBeUndefined();
		expect(env.MY_CUSTOM_SECRET).toBeUndefined();
		expect(env.DB_PASSWORD).toBeUndefined();
		expect(env.USERPROFILE).toBeUndefined();
		expect(env.APPDATA).toBeUndefined();
		expect(env.HOST_PATH_VAR).toBeUndefined();

		expect(env.RUST_BACKTRACE).toBe("1");
		expect(env.FORCE_COLOR).toBe("1");
		expect(env.CI).toBe("true");
		expect(env.HOME).toBe(SANDBOX_HOME_DIR);
		expect(env.PATH).toBe("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
	});

	it("constructs isolated bwrap argv with --tmpfs /, read-only /usr, and --share-net when network=allow", () => {
		const argv = buildBwrapArgv({
			linuxWorkspacePath: "/mnt/j/Projects/demo",
			linuxAdditionalDirs: ["/mnt/j/Shared"],
			sandboxCwd: "/workspace/packages/app",
			command: "npm test",
			env: { ANTHROPIC_API_KEY: "secret", NODE_ENV: "test" },
			config: {
				network: "allow",
				workspaceMode: "direct",
			},
		});

		expect(argv).toContain("--unshare-all");
		expect(argv).toContain("--share-net");
		expect(argv).toContain("--die-with-parent");
		expect(argv).toContain("--new-session");
		expect(argv).toContain("--clearenv");

		const bindIdx = argv.indexOf("/mnt/j/Projects/demo");
		expect(bindIdx).toBeGreaterThan(0);
		expect(argv[bindIdx - 1]).toBe("--bind");
		expect(argv[bindIdx + 1]).toBe(SANDBOX_WORKSPACE_ROOT);

		const extraIdx = argv.indexOf("/mnt/j/Shared");
		expect(extraIdx).toBeGreaterThan(0);
		expect(argv[extraIdx - 1]).toBe("--bind");
		expect(argv[extraIdx + 1]).toBe("/workspace-extra/0");

		// Never binds /mnt/c or /mnt/z
		expect(argv).not.toContain("/mnt/c");
		expect(argv).not.toContain("/mnt/z");
		expect(argv.join(" ")).not.toContain("ANTHROPIC_API_KEY");
		expect(argv).toContain("NODE_ENV");
	});

	it("omits --share-net when network=none and uses --ro-bind when workspaceMode=ro", () => {
		const argv = buildBwrapArgv({
			linuxWorkspacePath: "/mnt/j/Projects/demo",
			sandboxCwd: "/workspace",
			command: "ls",
			config: {
				network: "none",
				workspaceMode: "ro",
			},
		});

		expect(argv).toContain("--unshare-all");
		expect(argv).not.toContain("--share-net");

		const bindIdx = argv.indexOf("/mnt/j/Projects/demo");
		expect(argv[bindIdx - 1]).toBe("--ro-bind");
	});
});

describe("WSL path translation & CWD sentinel", () => {
	const baseConfig: SandboxSessionConfig = {
		cwd: path.resolve("J:\\Projects\\demo"),
		additionalDirectories: [path.resolve("J:\\Projects\\shared")],
		network: "allow",
		workspaceMode: "direct",
		autoApprove: true,
	};

	it("translates Windows paths to /mnt/<drive> and maps workspace paths to /workspace", () => {
		if (process.platform === "win32") {
			expect(toWslLinuxPath("J:\\Projects\\demo")).toBe("/mnt/j/Projects/demo");
		}
		expect(hostPathToSandboxMount(path.join(baseConfig.cwd, "src", "index.ts"), baseConfig)).toBe(
			"/workspace/src/index.ts",
		);
		expect(hostPathToSandboxMount(path.join(baseConfig.additionalDirectories[0]!, "lib.ts"), baseConfig)).toBe(
			"/workspace-extra/0/lib.ts",
		);
		expect(sandboxMountToHostPath("/workspace/src/index.ts", baseConfig)).toBe(
			path.join(baseConfig.cwd, "src", "index.ts"),
		);
		expect(sandboxMountToHostPath("/workspace-extra/0/lib.ts", baseConfig)).toBe(
			path.join(baseConfig.additionalDirectories[0]!, "lib.ts"),
		);
	});

	it("extracts and strips the CWD sentinel without losing command output", () => {
		const wrapped = wrapCommandWithCwdProbe("echo hello");
		expect(wrapped).toContain("__OMP_SANDBOX_CWD__:");

		const raw = "hello\n__OMP_SANDBOX_CWD__:/workspace/sub\n";
		const { cleaned, sandboxWorkingDir } = extractCwdSentinel(raw);
		expect(cleaned).toBe("hello");
		expect(sandboxWorkingDir).toBe("/workspace/sub");
	});
});

describe("Extensible SandboxBackend Registry", () => {
	it("allows registering and resolving custom backends alongside built-ins", async () => {
		const mockBackend: SandboxBackend = {
			id: "custom-mock",
			displayName: "Custom Mock Sandbox",
			async preflight() {
				return { ok: true };
			},
			toSandboxPath(p) {
				return p;
			},
			toHostPath(p) {
				return p;
			},
			async runCommand() {
				return {
					stdout: "mocked\n",
					stderr: "",
					combinedOutput: "mocked\n",
					exitCode: 0,
					cancelled: false,
				};
			},
		};

		registerSandboxBackend(mockBackend);
		try {
			expect(getSandboxBackend("custom-mock")).toBe(mockBackend);
			expect(resolveSandboxBackend("custom-mock")).toBe(mockBackend);
		} finally {
			unregisterSandboxBackend("custom-mock");
		}
	});
});

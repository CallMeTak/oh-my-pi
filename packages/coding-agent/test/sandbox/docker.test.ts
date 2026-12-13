import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
	buildDockerExecArgv,
	buildDockerRunArgv,
	DEFAULT_DOCKER_SANDBOX_IMAGE,
	DockerSandboxBackend,
	resolveSandboxBackend,
	SandboxRuntime,
} from "../../src/sandbox";

describe("DockerSandboxBackend argv builders", () => {
	it("builds hardened docker run argv with workspace and extra mounts", () => {
		const args = buildDockerRunArgv({
			containerName: "omp-sandbox-test",
			image: DEFAULT_DOCKER_SANDBOX_IMAGE,
			config: {
				cwd: "/tmp/proj",
				additionalDirectories: ["/tmp/extra"],
				network: "none",
				workspaceMode: "ro",
				extraMounts: [{ hostPath: "/tmp/ro-data", sandboxPath: "/data", readOnly: true }],
			},
		});

		expect(args).toContain("run");
		expect(args).toContain("--rm");
		expect(args).toContain("--init");
		expect(args).toContain("--cap-drop=ALL");
		expect(args).toContain("--cap-add=SETUID");
		expect(args).toContain("--pids-limit=512");
		expect(args).toContain("--network=none");
		expect(args).toContain(`${path.resolve("/tmp/proj")}:/workspace:ro`);
		expect(args).toContain(`${path.resolve("/tmp/extra")}:/workspace-extra/0:ro`);
		expect(args).toContain(`${path.resolve("/tmp/ro-data")}:/data:ro`);
		expect(args).toContain(DEFAULT_DOCKER_SANDBOX_IMAGE);
	});

	it("omits --network=none when network is allowed and mounts rw in direct mode", () => {
		const args = buildDockerRunArgv({
			containerName: "omp-sandbox-rw",
			image: "ubuntu:24.04",
			config: {
				cwd: "/tmp/proj",
				additionalDirectories: [],
				network: "allow",
				workspaceMode: "direct",
			},
		});

		expect(args).not.toContain("--network=none");
		expect(args).toContain(`${path.resolve("/tmp/proj")}:/workspace:rw`);
	});

	it("strips secret env vars and Windows host paths in docker exec argv", () => {
		const args = buildDockerExecArgv({
			containerName: "omp-sandbox-exec",
			sandboxCwd: "/workspace",
			command: "echo hi",
			env: {
				OPENAI_API_KEY: "sk-secret",
				GITHUB_TOKEN: "ghp_secret",
				WIN_PATH: "C:\\Users\\tak\\secret",
				CI: "true",
			},
		});

		const joined = args.join("\n");
		expect(joined).not.toContain("sk-secret");
		expect(joined).not.toContain("ghp_secret");
		expect(joined).not.toContain("C:\\Users\\tak");
		expect(joined).toContain("CI=true");
		expect(joined).toContain("DEBIAN_FRONTEND=noninteractive");
		expect(joined).toContain("HOME=/root");
	});

	it("resolves 'docker' from the sandbox backend registry", () => {
		const backend = resolveSandboxBackend("docker");
		expect(backend).toBeInstanceOf(DockerSandboxBackend);
		expect(backend.id).toBe("docker");
	});
});

describe("DockerSandboxBackend live integration", () => {
	const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "omp-docker-sbx-"));
	let runtime: SandboxRuntime | undefined;

	afterAll(async () => {
		await runtime?.dispose();
		fs.rmSync(tmpDir, { recursive: true, force: true });
	});

	it(
		"runs commands as container root, persists state across calls, isolates host, and cleans up on dispose",
		async () => {
			const backend = new DockerSandboxBackend();
			const preflight = await backend.preflight({
				cwd: tmpDir,
				additionalDirectories: [],
				network: "allow",
				workspaceMode: "direct",
				autoApprove: true,
				dockerImage: "ubuntu:24.04",
			});
			if (!preflight.ok) {
				// Skip cleanly in environments without a running Docker daemon.
				console.warn(`Skipping live Docker sandbox test: ${preflight.reason}`);
				return;
			}

			runtime = await SandboxRuntime.create({
				backendId: "docker",
				skipPreflight: true,
				config: {
					cwd: tmpDir,
					additionalDirectories: [],
					network: "allow",
					workspaceMode: "direct",
					autoApprove: true,
					dockerImage: "ubuntu:24.04",
				},
			});

			// 1. Container runs as uid 0, sees /workspace, and has no host /mnt/c or leaked secrets.
			const r1 = await runtime.runCommand({
				command:
					'echo "uid=$(id -u)" && test ! -d /mnt/c && echo "no_host_c=1" && echo "hello-from-docker" > /workspace/proof.txt && touch /usr/local/bin/custom-tool-marker',
				env: { OPENAI_API_KEY: "should-not-leak" },
			});
			expect(r1.exitCode).toBe(0);
			expect(r1.stdout).toContain("uid=0");
			expect(r1.stdout).toContain("no_host_c=1");
			expect(fs.readFileSync(path.join(tmpDir, "proof.txt"), "utf-8").trim()).toBe("hello-from-docker");

			// 2. Installed binary/marker in /usr/local/bin persists across turns in the same session!
			const r2 = await runtime.runCommand({
				command: 'test -f /usr/local/bin/custom-tool-marker && echo "persisted=1" && echo "secret=${OPENAI_API_KEY:-none}"',
				env: { OPENAI_API_KEY: "should-not-leak" },
			});
			expect(r2.exitCode).toBe(0);
			expect(r2.stdout).toContain("persisted=1");
			expect(r2.stdout).toContain("secret=none");

			// 3. Disposing removes the container cleanly.
			await runtime.dispose();
			runtime = undefined;
		},
		120_000,
	);
});

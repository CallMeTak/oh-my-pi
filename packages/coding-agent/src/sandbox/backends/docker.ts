/**
 * Disposable Docker Container (`docker`) Sandbox Backend.
 *
 * Runs one isolated, disposable container per OMP session (`docker run -d --rm ...`)
 * and executes each command via `docker exec`. Keeps `omp` native on the host
 * (preserving Paseo RPC, Basalt, and host MCP servers) while giving the agent full
 * `apt-get` / root package installation inside the throwaway container with zero
 * access to host drives (`C:\`, `Z:\`, etc.) or host secret environment variables.
 */
import * as crypto from "node:crypto";
import * as path from "node:path";
import type {
	SandboxBackend,
	SandboxCommandRequest,
	SandboxCommandResult,
	SandboxPreflightResult,
	SandboxSessionConfig,
} from "../types";
import {
	SANDBOX_EXTRA_ROOT_PREFIX,
	SANDBOX_WORKSPACE_ROOT,
	sanitizeSandboxEnv,
} from "./bwrap-args";
import {
	hostPathToSandboxMount,
	sandboxMountToHostPath,
	spawnSandboxedProcess,
	wrapCommandWithCwdProbe,
} from "./wsl-bwrap";

export const DEFAULT_DOCKER_SANDBOX_IMAGE = "ubuntu:24.04";

/**
 * Minimal Linux capability set required for `apt-get` / `dpkg` and normal user-space
 * package installation inside a container, while dropping dangerous capabilities
 * (`SYS_ADMIN`, `SYS_PTRACE`, `NET_RAW`, `MKNOD`, etc.).
 */
export const DOCKER_SANDBOX_CAP_ADD = [
	"CHOWN",
	"DAC_OVERRIDE",
	"FOWNER",
	"FSETID",
	"KILL",
	"SETGID",
	"SETUID",
	"SETPCAP",
	"NET_BIND_SERVICE",
] as const;

export interface DockerRunArgvInput {
	containerName: string;
	image: string;
	config: Pick<SandboxSessionConfig, "cwd" | "additionalDirectories" | "network" | "workspaceMode" | "extraMounts">;
}

/**
 * Build the `docker run` argument vector (excluding the leading `docker` binary).
 * Pure and deterministic for unit testing.
 */
export function buildDockerRunArgv(input: DockerRunArgvInput): string[] {
	const { containerName, image, config } = input;
	const rwFlag = config.workspaceMode === "ro" ? "ro" : "rw";
	const args: string[] = [
		"run",
		"-d",
		"--rm",
		"--init",
		"--name",
		containerName,
		"--label",
		"omp.sandbox=true",
		"--label",
		`omp.pid=${process.pid}`,
		"--cap-drop=ALL",
		...DOCKER_SANDBOX_CAP_ADD.map(cap => `--cap-add=${cap}`),
		"--pids-limit=512",
		...(config.network === "none" ? ["--network=none"] : []),
		"-v",
		`${path.resolve(config.cwd)}:${SANDBOX_WORKSPACE_ROOT}:${rwFlag}`,
	];

	for (let i = 0; i < config.additionalDirectories.length; i++) {
		const hostDir = path.resolve(config.additionalDirectories[i]!);
		args.push("-v", `${hostDir}:${SANDBOX_EXTRA_ROOT_PREFIX}/${i}:${rwFlag}`);
	}

	if (config.extraMounts) {
		for (const mount of config.extraMounts) {
			const mode = mount.readOnly ? "ro" : "rw";
			args.push("-v", `${path.resolve(mount.hostPath)}:${mount.sandboxPath}:${mode}`);
		}
	}

	args.push(
		"-w",
		SANDBOX_WORKSPACE_ROOT,
		"-e",
		"DEBIAN_FRONTEND=noninteractive",
		image,
		"sh",
		"-c",
		"trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done",
	);

	return args;
}

export interface DockerExecArgvInput {
	containerName: string;
	sandboxCwd: string;
	command: string;
	env?: Record<string, string>;
}

/**
 * Build the `docker exec` argument vector (excluding the leading `docker` binary).
 * Filters caller environment variables via `sanitizeSandboxEnv` so host secrets
 * and Windows paths never enter the container.
 */
export function buildDockerExecArgv(input: DockerExecArgvInput): string[] {
	const cleanEnv = sanitizeSandboxEnv(input.env);
	// Inside the disposable container, the agent runs as container root so `apt-get` works.
	cleanEnv.HOME = "/root";
	cleanEnv.USER = "root";
	cleanEnv.LOGNAME = "root";
	cleanEnv.DEBIAN_FRONTEND = "noninteractive";
	cleanEnv.PATH = "/root/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

	const args: string[] = ["exec", "-w", input.sandboxCwd];
	for (const [k, v] of Object.entries(cleanEnv)) {
		args.push("-e", `${k}=${v}`);
	}

	// Prefer bash when available in the image (e.g. ubuntu:24.04), fall back to sh (e.g. alpine).
	args.push(
		input.containerName,
		"sh",
		"-c",
		'if command -v bash >/dev/null 2>&1; then exec bash -c "$1"; else exec sh -c "$1"; fi',
		"--",
		input.command,
	);
	return args;
}

async function runDockerControl(
	args: string[],
	signal?: AbortSignal,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
	const proc = Bun.spawn(["docker", ...args], {
		stdin: "ignore",
		stdout: "pipe",
		stderr: "pipe",
	});
	const onAbort = () => {
		try {
			proc.kill();
		} catch {
			// Already exited.
		}
	};
	if (signal) {
		if (signal.aborted) {
			onAbort();
		} else {
			signal.addEventListener("abort", onAbort, { once: true });
		}
	}
	try {
		const [stdout, stderr, exitCode] = await Promise.all([
			new Response(proc.stdout).text(),
			new Response(proc.stderr).text(),
			proc.exited,
		]);
		return { exitCode, stdout, stderr };
	} finally {
		if (signal) signal.removeEventListener("abort", onAbort);
	}
}

export class DockerSandboxBackend implements SandboxBackend {
	readonly id = "docker";
	readonly displayName = "Docker Container";

	private containerName: string | undefined;
	private containerStartPromise: Promise<string> | undefined;

	async preflight(config: SandboxSessionConfig, signal?: AbortSignal): Promise<SandboxPreflightResult> {
		const image = config.dockerImage?.trim() || DEFAULT_DOCKER_SANDBOX_IMAGE;

		try {
			const info = await runDockerControl(["info", "--format", "{{.ServerVersion}}"], signal);
			if (info.exitCode !== 0) {
				const detail = info.stderr.trim() || info.stdout.trim();
				return {
					ok: false,
					reason: `Docker daemon is not reachable (exit ${info.exitCode})${detail ? `: ${detail}` : ""}.`,
					remediation: "Start Docker Desktop (or the Docker daemon) and verify `docker info` succeeds.",
				};
			}

			const inspect = await runDockerControl(["image", "inspect", image], signal);
			if (inspect.exitCode !== 0) {
				if (config.network === "none") {
					return {
						ok: false,
						reason: `Docker image "${image}" is not present locally and sandbox network is disabled.`,
						remediation: `Run: docker pull ${image}`,
					};
				}
				const pull = await runDockerControl(["pull", image], signal);
				if (pull.exitCode !== 0) {
					const detail = pull.stderr.trim() || pull.stdout.trim();
					return {
						ok: false,
						reason: `Failed to pull Docker image "${image}" (exit ${pull.exitCode})${detail ? `: ${detail}` : ""}.`,
						remediation: `Verify the image name or pull it manually with: docker pull ${image}`,
					};
				}
			}

			return { ok: true };
		} catch (err) {
			return {
				ok: false,
				reason: `Failed to execute docker CLI: ${err instanceof Error ? err.message : String(err)}`,
				remediation: "Install Docker Desktop and ensure `docker` is on PATH.",
			};
		}
	}

	toSandboxPath(hostPath: string, config: SandboxSessionConfig): string {
		return hostPathToSandboxMount(hostPath, config);
	}

	toHostPath(sandboxPath: string, config: SandboxSessionConfig): string {
		return sandboxMountToHostPath(sandboxPath, config);
	}

	private async ensureContainer(config: SandboxSessionConfig, signal?: AbortSignal): Promise<string> {
		if (this.containerName) return this.containerName;
		if (this.containerStartPromise) return this.containerStartPromise;

		this.containerStartPromise = (async () => {
			const image = config.dockerImage?.trim() || DEFAULT_DOCKER_SANDBOX_IMAGE;
			const name = `omp-sandbox-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
			const runArgv = buildDockerRunArgv({ containerName: name, image, config });
			const res = await runDockerControl(runArgv, signal);
			if (res.exitCode !== 0) {
				const detail = res.stderr.trim() || res.stdout.trim();
				throw new Error(
					`Failed to start Docker sandbox container "${name}" using image "${image}" (exit ${res.exitCode})${detail ? `: ${detail}` : ""}`,
				);
			}
			this.containerName = name;
			return name;
		})();

		try {
			return await this.containerStartPromise;
		} finally {
			this.containerStartPromise = undefined;
		}
	}

	async runCommand(req: SandboxCommandRequest, config: SandboxSessionConfig): Promise<SandboxCommandResult> {
		const containerName = await this.ensureContainer(config, req.signal);
		const sandboxCwd = this.toSandboxPath(req.cwd || config.cwd, config);
		const wrappedCommand = wrapCommandWithCwdProbe(req.command);
		const execArgv = buildDockerExecArgv({
			containerName,
			sandboxCwd,
			command: wrappedCommand,
			env: req.env,
		});

		return spawnSandboxedProcess(
			"docker",
			execArgv,
			{
				timeoutMs: req.timeoutMs,
				signal: req.signal,
				onChunk: req.onChunk,
				filterStderrNoise: false,
			},
			config,
		);
	}

	async dispose(): Promise<void> {
		const name = this.containerName;
		this.containerName = undefined;
		if (!name) return;
		try {
			await runDockerControl(["rm", "-f", name]);
		} catch {
			// Container may already be stopped/removed.
		}
	}
}

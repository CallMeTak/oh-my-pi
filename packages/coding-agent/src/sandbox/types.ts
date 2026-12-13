/**
 * Pluggable Sandbox Runtime & Backend Contracts.
 *
 * Separates policy/orchestration (SandboxRuntime) from execution providers
 * (SandboxBackend: WslBwrapBackend, LinuxBwrapBackend, future Docker/HCS backends).
 */

export type SandboxNetworkPolicy = "allow" | "none";
export type SandboxWorkspaceMode = "direct" | "worktree" | "ro";

export interface SandboxMount {
	hostPath: string;
	sandboxPath: string;
	readOnly?: boolean;
}

export interface SandboxSessionConfig {
	/** Primary host workspace directory (cwd), or the active worktree directory when workspaceMode === "worktree". */
	cwd: string;
	/** Original host cwd before any worktree redirection. */
	originalCwd?: string;
	/** Additional allowed host directories (--add-dir). */
	additionalDirectories: readonly string[];
	/** Network isolation policy. */
	network: SandboxNetworkPolicy;
	/** Workspace mount mode. */
	workspaceMode: SandboxWorkspaceMode;
	/** Whether jailed bash and confined workspace writes auto-approve without user prompts. */
	autoApprove: boolean;
	/** Extra read-only or read-write mounts. */
	extraMounts?: readonly SandboxMount[];
	/** WSL distribution name (for wsl-bwrap backend). */
	wslDistro?: string;
	/** Docker image name (for docker backend, defaults to 'ubuntu:24.04'). */
	dockerImage?: string;
}

export interface SandboxCommandRequest {
	command: string;
	/** Host or sandbox working directory. */
	cwd: string;
	env: Record<string, string>;
	timeoutMs?: number;
	signal?: AbortSignal;
	onChunk?: (chunk: string) => void;
}

export interface SandboxCommandResult {
	stdout: string;
	stderr: string;
	combinedOutput: string;
	exitCode: number | undefined;
	cancelled: boolean;
	timedOut?: boolean;
	workingDir?: string;
}

export interface SandboxPreflightResult {
	ok: boolean;
	reason?: string;
	remediation?: string;
}

/**
 * Pluggable interface implemented by every sandbox provider
 * (WslBwrapBackend, LinuxBwrapBackend, future Docker/HCS backends).
 */
export interface SandboxBackend {
	readonly id: string;
	readonly displayName: string;

	/** Verify backend prerequisites (e.g., WSL + bwrap binary availability). */
	preflight(config: SandboxSessionConfig, signal?: AbortSignal): Promise<SandboxPreflightResult>;

	/** Translate a host path inside allowed roots to its path inside the sandbox. */
	toSandboxPath(hostPath: string, config: SandboxSessionConfig): string;

	/** Translate a sandbox path back to its host path. */
	toHostPath(sandboxPath: string, config: SandboxSessionConfig): string;

	/** Execute a shell command inside the sandbox with streaming output and cancellation. */
	runCommand(req: SandboxCommandRequest, config: SandboxSessionConfig): Promise<SandboxCommandResult>;

	/** Optional cleanup hook when the session closes. */
	dispose?(): Promise<void>;
}

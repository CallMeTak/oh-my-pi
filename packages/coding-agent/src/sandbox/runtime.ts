/**
 * SandboxRuntime — Session coordinator for workspace confinement, capability gating,
 * worktree isolation, and backend command execution.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { SANDBOX_EXTRA_ROOT_PREFIX, SANDBOX_WORKSPACE_ROOT } from "./backends/bwrap-args";
import { resolveSandboxBackend } from "./registry";
import type {
	SandboxBackend,
	SandboxCommandRequest,
	SandboxCommandResult,
	SandboxPreflightResult,
	SandboxSessionConfig,
} from "./types";

/**
 * Capabilities containing executable code or host process configurations that MUST NOT
 * be loaded from a `level === "project"` source on the host when sandbox mode is active.
 * Passive text capabilities (`context-files` like AGENTS.md, `rules`, `skills`, `prompts`)
 * remain allowed.
 */
export const SANDBOX_BLOCKED_PROJECT_CAPABILITIES: ReadonlySet<string> = new Set([
	"extensions",
	"extension-modules",
	"hooks",
	"tools",
	"mcp",
	"settings",
	"slash-commands",
]);

export class SandboxViolationError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SandboxViolationError";
	}
}

export class SandboxRuntime {
	readonly backend: SandboxBackend;
	readonly config: SandboxSessionConfig;
	private worktreePath?: string;

	constructor(backend: SandboxBackend, config: SandboxSessionConfig, worktreePath?: string) {
		this.backend = backend;
		this.config = {
			...config,
			cwd: path.resolve(config.cwd),
			additionalDirectories: config.additionalDirectories.map(d => path.resolve(d)),
		};
		this.worktreePath = worktreePath;
	}

	/**
	 * Initialize and verify a SandboxRuntime (running backend preflight and creating
	 * a disposable git worktree when `workspaceMode === "worktree"`).
	 */
	static async create(
		options: {
			backendId?: string;
			config: SandboxSessionConfig;
			skipPreflight?: boolean;
		},
		signal?: AbortSignal,
	): Promise<SandboxRuntime> {
		const backend = resolveSandboxBackend(options.backendId ?? "auto");
		let effectiveConfig = {
			...options.config,
			cwd: path.resolve(options.config.cwd),
			originalCwd: path.resolve(options.config.originalCwd ?? options.config.cwd),
			additionalDirectories: options.config.additionalDirectories.map(d => path.resolve(d)),
		};

		let createdWorktree: string | undefined;
		if (effectiveConfig.workspaceMode === "worktree") {
			createdWorktree = await createSandboxGitWorktree(effectiveConfig.cwd);
			effectiveConfig = {
				...effectiveConfig,
				cwd: createdWorktree,
			};
		}

		if (!options.skipPreflight) {
			const preflight = await backend.preflight(effectiveConfig, signal);
			if (!preflight.ok) {
				const hint = preflight.remediation ? `\nRemediation: ${preflight.remediation}` : "";
				throw new Error(`Sandbox preflight failed (${backend.displayName}): ${preflight.reason ?? "unknown error"}${hint}`);
			}
		}

		return new SandboxRuntime(backend, effectiveConfig, createdWorktree);
	}

	/** All host directories that tools are permitted to access in this sandbox session. */
	allowedRoots(): readonly string[] {
		return [this.config.cwd, ...this.config.additionalDirectories];
	}

	/** Run backend preflight check. */
	async preflight(signal?: AbortSignal): Promise<SandboxPreflightResult> {
		return this.backend.preflight(this.config, signal);
	}

	/**
	 * If `rawPath` is a sandbox-internal path (`/workspace` or `/workspace-extra/<i>`),
	 * translate it to the corresponding host path before host path resolution.
	 */
	translateInputPath(rawPath: string): string {
		const normalized = rawPath.replace(/\\/g, "/");
		if (
			normalized === SANDBOX_WORKSPACE_ROOT ||
			normalized.startsWith(`${SANDBOX_WORKSPACE_ROOT}/`) ||
			normalized === SANDBOX_EXTRA_ROOT_PREFIX ||
			normalized.startsWith(`${SANDBOX_EXTRA_ROOT_PREFIX}/`)
		) {
			return this.backend.toHostPath(normalized, this.config);
		}
		return rawPath;
	}

	/** Execute a command inside the sandbox backend. */
	async runCommand(req: Omit<SandboxCommandRequest, "cwd"> & { cwd?: string }): Promise<SandboxCommandResult> {
		const effectiveCwd = req.cwd ? this.translateInputPath(req.cwd) : this.config.cwd;
		return this.backend.runCommand(
			{
				...req,
				cwd: effectiveCwd,
			},
			this.config,
		);
	}

	/** Whether a capability ID must have its `level === "project"` items suppressed on the host. */
	isProjectCapabilityBlocked(capabilityId: string): boolean {
		return SANDBOX_BLOCKED_PROJECT_CAPABILITIES.has(capabilityId);
	}

	/** Dispose backend resources. Note: git worktrees are preserved if dirty so work is not lost. */
	async dispose(): Promise<void> {
		await this.backend.dispose?.();
	}

	/** Path of the isolated git worktree created for this session, if `workspaceMode === "worktree"`. */
	getWorktreePath(): string | undefined {
		return this.worktreePath;
	}

	// =========================================================================
	// Active Runtime Stack
	// =========================================================================

	private static readonly activeStack: SandboxRuntime[] = [];

	/** Return the currently active SandboxRuntime, or `undefined` when sandboxing is off. */
	static current(): SandboxRuntime | undefined {
		return SandboxRuntime.activeStack.at(-1);
	}

	/** Push `runtime` onto the active stack and return an idempotent release function. */
	static activate(runtime: SandboxRuntime): () => void {
		SandboxRuntime.activeStack.push(runtime);
		let released = false;
		return () => {
			if (released) return;
			released = true;
			const idx = SandboxRuntime.activeStack.lastIndexOf(runtime);
			if (idx !== -1) {
				SandboxRuntime.activeStack.splice(idx, 1);
			}
		};
	}

	/** Run `fn` with `runtime` active on the stack, releasing it when `fn` settles. */
	static async withRuntime<T>(runtime: SandboxRuntime, fn: () => Promise<T> | T): Promise<T> {
		const release = SandboxRuntime.activate(runtime);
		try {
			return await fn();
		} finally {
			release();
		}
	}
}

async function createSandboxGitWorktree(repoDir: string): Promise<string> {
	const baseDir = path.join(os.tmpdir(), "omp-sandbox-worktrees");
	await fs.promises.mkdir(baseDir, { recursive: true });
	const stamp = `${Date.now()}-${process.pid}`;
	const worktreeDir = path.join(baseDir, `${path.basename(repoDir)}-${stamp}`);

	const proc = Bun.spawn(["git", "worktree", "add", "--detach", worktreeDir, "HEAD"], {
		cwd: repoDir,
		stdin: "ignore",
		stdout: "pipe",
		stderr: "pipe",
	});
	const exitCode = await proc.exited;
	if (exitCode !== 0) {
		const stderr = (await new Response(proc.stderr).text()).trim();
		throw new Error(
			`Failed to create sandbox git worktree at "${worktreeDir}" (exit ${exitCode})${stderr ? `: ${stderr}` : ""}`,
		);
	}
	return worktreeDir;
}

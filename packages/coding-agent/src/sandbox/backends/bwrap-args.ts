/**
 * Pure, deterministic builder for Bubblewrap (`bwrap`) command-line arguments
 * and environment sanitization.
 */
import * as path from "node:path";
import type { SandboxMount, SandboxSessionConfig } from "../types";

export const SANDBOX_WORKSPACE_ROOT = "/workspace";
export const SANDBOX_EXTRA_ROOT_PREFIX = "/workspace-extra";
export const SANDBOX_HOME_DIR = "/home/sandbox";

/**
 * Secret environment variable patterns that must NEVER cross into the sandbox,
 * even if present in the caller's environment.
 */
const SECRET_ENV_NAME_RE =
	/(?:^|_)(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|AUTH|COOKIE|SESSION_KEY)(?:$|_)|^(?:ANTHROPIC_|OPENAI_|GEMINI_|GOOGLE_API|AWS_|AZURE_|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|NPM_TOKEN|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|OPENROUTER_|DEEPSEEK_|MISTRAL_|COHERE_|GROQ_|XAI_|TOGETHER_|FIREWORKS_|REPLICATE_|PERPLEXITY_|CEREBRAS_|SAMBANOVA_|MOONSHOT_|MINIMAX_|ZHIPU_|DASHSCOPE_|SILICONFLOW_|CLOUDFLARE_API|STRIPE_|SUPABASE_|DATABASE_URL|REDIS_URL)/i;

const SAFE_ENV_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Host environment variables that belong to the outer OS/user and would break the isolated Linux filesystem. */
const BLOCKED_HOST_ENV_NAMES = new Set([
	"HOME",
	"USERPROFILE",
	"APPDATA",
	"LOCALAPPDATA",
	"TEMP",
	"TMP",
	"TMPDIR",
	"PATH",
	"PATHEXT",
	"ComSpec",
	"SystemRoot",
	"windir",
	"WSL_INTEROP",
	"WSLENV",
	"LD_PRELOAD",
	"LD_LIBRARY_PATH",
	"DYLD_INSERT_LIBRARIES",
	"NODE_OPTIONS",
	"BUN_OPTIONS",
	"PYTHONSTARTUP",
	"BASH_ENV",
	"ENV",
]);

export interface BwrapBuildInput {
	/** Path to the workspace directory as seen by the Linux host running `bwrap` (e.g. `/mnt/j/Projects/app` under WSL). */
	linuxWorkspacePath: string;
	/** Additional allowed directories as seen by the Linux host running `bwrap`. */
	linuxAdditionalDirs?: readonly string[];
	/** Working directory inside the sandbox (e.g. `/workspace` or `/workspace/subdir`). */
	sandboxCwd: string;
	/** Shell command string to run inside `bash -c`. */
	command: string;
	/** Caller environment variables to filter and forward. */
	env?: Record<string, string>;
	/** Sandbox session config. */
	config: Pick<SandboxSessionConfig, "network" | "workspaceMode" | "extraMounts">;
}

/**
 * Filter caller environment variables so credentials and host-OS paths are stripped
 * while benign build/test flags (e.g. `RUST_BACKTRACE`, `FORCE_COLOR`, `CI`) are kept.
 */
export function sanitizeSandboxEnv(callerEnv?: Record<string, string>): Record<string, string> {
	const out: Record<string, string> = {
		PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		HOME: SANDBOX_HOME_DIR,
		TMPDIR: "/tmp",
		TEMP: "/tmp",
		TMP: "/tmp",
		USER: "sandbox",
		LOGNAME: "sandbox",
		SHELL: "/bin/bash",
		TERM: callerEnv?.TERM || "xterm-256color",
		LANG: callerEnv?.LANG || "C.UTF-8",
	};

	if (!callerEnv) return out;

	for (const [key, value] of Object.entries(callerEnv)) {
		if (typeof value !== "string") continue;
		if (!SAFE_ENV_IDENT_RE.test(key)) continue;
		if (BLOCKED_HOST_ENV_NAMES.has(key)) continue;
		if (SECRET_ENV_NAME_RE.test(key)) continue;
		// Never forward Windows drive paths or /mnt/<drive> paths in env values
		if (/^[A-Za-z]:[/\\]/.test(value) || /^\/mnt\/[a-z]\//i.test(value)) continue;
		out[key] = value;
	}

	return out;
}

/**
 * Build the `bwrap` argument vector (excluding the leading `bwrap` binary name).
 *
 * Security invariants:
 * - Starts from an empty tmpfs root (`--tmpfs /`) so host mounts (`/mnt/c`, `/mnt/z`, `/home`, etc.) do not exist.
 * - Mounts standard Linux runtime paths (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`) read-only (`--ro-bind`).
 * - Binds ONLY `linuxWorkspacePath` at `/workspace` (read-only when `workspaceMode === "ro"`, else read-write).
 * - Unshares all namespaces (`--unshare-all`) and only re-shares network (`--share-net`) when `config.network === "allow"`.
 * - Enforces `--die-with-parent`, `--new-session`, and `--clearenv`.
 */
export function buildBwrapArgv(input: BwrapBuildInput): string[] {
	const { linuxWorkspacePath, linuxAdditionalDirs = [], sandboxCwd, command, env, config } = input;
	const args: string[] = [
		"--unshare-all",
		...(config.network === "allow" ? ["--share-net"] : []),
		"--die-with-parent",
		"--new-session",
		"--tmpfs",
		"/",
		"--ro-bind",
		"/usr",
		"/usr",
		"--ro-bind-try",
		"/bin",
		"/bin",
		"--ro-bind-try",
		"/sbin",
		"/sbin",
		"--ro-bind-try",
		"/lib",
		"/lib",
		"--ro-bind-try",
		"/lib32",
		"/lib32",
		"--ro-bind-try",
		"/lib64",
		"/lib64",
		"--ro-bind-try",
		"/etc/resolv.conf",
		"/etc/resolv.conf",
		"--ro-bind-try",
		"/etc/hosts",
		"/etc/hosts",
		"--ro-bind-try",
		"/etc/nsswitch.conf",
		"/etc/nsswitch.conf",
		"--ro-bind-try",
		"/etc/ssl",
		"/etc/ssl",
		"--ro-bind-try",
		"/etc/ca-certificates",
		"/etc/ca-certificates",
		"--ro-bind-try",
		"/etc/pki",
		"/etc/pki",
		"--ro-bind-try",
		"/etc/alternatives",
		"/etc/alternatives",
		"--ro-bind-try",
		"/etc/gitconfig",
		"/etc/gitconfig",
		"--proc",
		"/proc",
		"--dev",
		"/dev",
		"--tmpfs",
		"/tmp",
		"--tmpfs",
		"/run",
		"--dir",
		SANDBOX_HOME_DIR,
		"--tmpfs",
		SANDBOX_HOME_DIR,
	];

	const workspaceBindFlag = config.workspaceMode === "ro" ? "--ro-bind" : "--bind";
	args.push(workspaceBindFlag, linuxWorkspacePath, SANDBOX_WORKSPACE_ROOT);

	for (let i = 0; i < linuxAdditionalDirs.length; i++) {
		const extraDir = linuxAdditionalDirs[i]!;
		const target = `${SANDBOX_EXTRA_ROOT_PREFIX}/${i}`;
		args.push(workspaceBindFlag, extraDir, target);
	}

	if (config.extraMounts) {
		for (const mount of config.extraMounts) {
			const flag = mount.readOnly !== false ? "--ro-bind" : "--bind";
			const target = path.posix.normalize(mount.sandboxPath);
			args.push(flag, mount.hostPath, target);
		}
	}

	args.push("--chdir", sandboxCwd, "--clearenv");

	const cleanEnv = sanitizeSandboxEnv(env);
	for (const [key, value] of Object.entries(cleanEnv)) {
		args.push("--setenv", key, value);
	}

	args.push("--", "/bin/bash", "-c", command);
	return args;
}

export type { SandboxMount };

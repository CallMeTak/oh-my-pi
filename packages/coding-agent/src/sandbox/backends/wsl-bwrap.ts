/**
 * WSL2 + Bubblewrap (`wsl-bwrap`) Sandbox Backend.
 *
 * Executes commands inside an isolated Linux namespace jail via `wsl.exe` + `bwrap`,
 * binding only the active workspace at `/workspace` (and any explicit `--add-dir`
 * directories at `/workspace-extra/<idx>`).
 */
import * as path from "node:path";
import { windowsPathToWslMount } from "@oh-my-pi/pi-utils";
import type {
	SandboxBackend,
	SandboxCommandRequest,
	SandboxCommandResult,
	SandboxPreflightResult,
	SandboxSessionConfig,
} from "../types";
import {
	buildBwrapArgv,
	SANDBOX_EXTRA_ROOT_PREFIX,
	SANDBOX_WORKSPACE_ROOT,
} from "./bwrap-args";

const CWD_SENTINEL_PREFIX = "__OMP_SANDBOX_CWD__:";

function toPosixRelative(from: string, to: string): string | null {
	const rel = path.relative(from, to);
	if (rel === "") return "";
	if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
	return rel.split(path.sep).join("/");
}

/**
 * Translate a host Windows path (or already-translated `/workspace` path) into
 * its mount point inside the sandbox (`/workspace/...` or `/workspace-extra/<i>/...`).
 */
export function hostPathToSandboxMount(hostPath: string, config: SandboxSessionConfig): string {
	const normalized = hostPath.replace(/\\/g, "/");
	if (
		normalized === SANDBOX_WORKSPACE_ROOT ||
		normalized.startsWith(`${SANDBOX_WORKSPACE_ROOT}/`) ||
		normalized.startsWith(`${SANDBOX_EXTRA_ROOT_PREFIX}/`)
	) {
		return path.posix.normalize(normalized);
	}

	const resolved = path.resolve(config.cwd, hostPath);
	const relPrimary = toPosixRelative(path.resolve(config.cwd), resolved);
	if (relPrimary !== null) {
		return relPrimary ? `${SANDBOX_WORKSPACE_ROOT}/${relPrimary}` : SANDBOX_WORKSPACE_ROOT;
	}

	for (let i = 0; i < config.additionalDirectories.length; i++) {
		const root = path.resolve(config.additionalDirectories[i]!);
		const relExtra = toPosixRelative(root, resolved);
		if (relExtra !== null) {
			const mountRoot = `${SANDBOX_EXTRA_ROOT_PREFIX}/${i}`;
			return relExtra ? `${mountRoot}/${relExtra}` : mountRoot;
		}
	}

	return SANDBOX_WORKSPACE_ROOT;
}

/**
 * Translate a sandbox path (`/workspace/...` or `/workspace-extra/<i>/...`) back
 * to its corresponding host path.
 */
export function sandboxMountToHostPath(sandboxPath: string, config: SandboxSessionConfig): string {
	const norm = path.posix.normalize(sandboxPath.replace(/\\/g, "/"));
	if (norm === SANDBOX_WORKSPACE_ROOT) {
		return path.resolve(config.cwd);
	}
	if (norm.startsWith(`${SANDBOX_WORKSPACE_ROOT}/`)) {
		const rel = norm.slice(SANDBOX_WORKSPACE_ROOT.length + 1);
		return path.resolve(config.cwd, ...rel.split("/"));
	}
	if (norm.startsWith(`${SANDBOX_EXTRA_ROOT_PREFIX}/`)) {
		const rest = norm.slice(SANDBOX_EXTRA_ROOT_PREFIX.length + 1);
		const slashIdx = rest.indexOf("/");
		const indexStr = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
		const idx = Number.parseInt(indexStr, 10);
		if (!Number.isNaN(idx) && idx >= 0 && idx < config.additionalDirectories.length) {
			const base = path.resolve(config.additionalDirectories[idx]!);
			if (slashIdx === -1) return base;
			const rel = rest.slice(slashIdx + 1);
			return path.resolve(base, ...rel.split("/"));
		}
	}
	return path.resolve(config.cwd);
}

/**
 * Convert a host path to the path seen by WSL before `bwrap` runs (`/mnt/<drive>/...`).
 */
export function toWslLinuxPath(hostPath: string): string {
	const resolved = path.resolve(hostPath);
	const wslMount = windowsPathToWslMount(resolved);
	if (wslMount) return wslMount;
	return resolved.replace(/\\/g, "/");
}

/**
 * Wrap the user's command so we capture the final `$PWD` inside the sandbox
 * without altering the command's exit code.
 */
export function wrapCommandWithCwdProbe(command: string): string {
	return `${command}\n__omp_ec=$?\nprintf '\\n${CWD_SENTINEL_PREFIX}%s\\n' "$PWD"\nexit $__omp_ec`;
}

/**
 * Strip the trailing `__OMP_SANDBOX_CWD__:<path>` sentinel from captured output
 * and return the cleaned output plus the reported sandbox working directory.
 */
export function extractCwdSentinel(output: string): { cleaned: string; sandboxWorkingDir?: string } {
	const markerIdx = output.lastIndexOf(CWD_SENTINEL_PREFIX);
	if (markerIdx === -1) return { cleaned: output };

	const lineStart = markerIdx > 0 && output[markerIdx - 1] === "\n" ? markerIdx - 1 : markerIdx;
	const afterPrefix = output.slice(markerIdx + CWD_SENTINEL_PREFIX.length);
	const newlineIdx = afterPrefix.indexOf("\n");
	const rawCwd = (newlineIdx === -1 ? afterPrefix : afterPrefix.slice(0, newlineIdx)).replace(/\r$/, "").trim();
	const tail = newlineIdx === -1 ? "" : afterPrefix.slice(newlineIdx + 1);
	const cleaned = output.slice(0, lineStart) + tail;
	return {
		cleaned,
		sandboxWorkingDir: rawCwd || undefined,
	};
}

/**
 * Filter WSL's benign automount stderr noise (`wsl: Failed to mount X:\...`)
 * that can appear before `bwrap` starts when an unrelated USB/virtual drive is offline.
 */
export function stripWslMountWarnings(text: string): string {
	return text.replace(/^wsl: Failed to mount [A-Za-z]:\\[^\r\n]*\r?\n?/gm, "");
}

export async function spawnSandboxedProcess(
	executable: string,
	argv: string[],
	options: {
		timeoutMs?: number;
		signal?: AbortSignal;
		onChunk?: (chunk: string) => void;
		filterStderrNoise?: boolean;
	},
	config: SandboxSessionConfig,
): Promise<SandboxCommandResult> {
	if (options.signal?.aborted) {
		return {
			stdout: "",
			stderr: "",
			combinedOutput: "",
			exitCode: undefined,
			cancelled: true,
		};
	}

	const proc = Bun.spawn([executable, ...argv], {
		stdin: "ignore",
		stdout: "pipe",
		stderr: "pipe",
	});

	let timedOut = false;
	let cancelled = false;
	let timer: ReturnType<typeof setTimeout> | undefined;

	const killProc = () => {
		try {
			proc.kill();
		} catch {
			// Process already exited.
		}
	};

	const onAbort = () => {
		cancelled = true;
		killProc();
	};

	if (options.signal) {
		options.signal.addEventListener("abort", onAbort, { once: true });
	}

	if (options.timeoutMs !== undefined && options.timeoutMs > 0) {
		timer = setTimeout(() => {
			timedOut = true;
			cancelled = true;
			killProc();
		}, options.timeoutMs);
	}

	const stdoutChunks: string[] = [];
	const stderrChunks: string[] = [];
	const combinedChunks: string[] = [];

	const readStream = async (
		stream: ReadableStream<Uint8Array> | null,
		target: string[],
		isStderr: boolean,
	): Promise<void> => {
		if (!stream) return;
		const reader = stream.getReader();
		const decoder = new TextDecoder();
		try {
			for (;;) {
				const { done, value } = await reader.read();
				if (done) break;
				let text = decoder.decode(value, { stream: true });
				if (isStderr && options.filterStderrNoise) {
					text = stripWslMountWarnings(text);
				}
				if (!text) continue;
				target.push(text);
				// Hold back the internal CWD sentinel from live streaming chunks
				const { cleaned } = extractCwdSentinel(text);
				if (cleaned) {
					combinedChunks.push(cleaned);
					options.onChunk?.(cleaned);
				} else if (!text.includes(CWD_SENTINEL_PREFIX)) {
					combinedChunks.push(text);
					options.onChunk?.(text);
				}
			}
			const tail = decoder.decode();
			if (tail) {
				target.push(tail);
				const { cleaned } = extractCwdSentinel(tail);
				if (cleaned) {
					combinedChunks.push(cleaned);
					options.onChunk?.(cleaned);
				}
			}
		} catch {
			// Stream closed on kill/abort.
		} finally {
			reader.releaseLock();
		}
	};

	try {
		await Promise.all([
			readStream(proc.stdout, stdoutChunks, false),
			readStream(proc.stderr, stderrChunks, true),
		]);
		const exitCode = await proc.exited;
		const rawStdout = stdoutChunks.join("");
		const rawStderr = stderrChunks.join("");
		const { cleaned: cleanStdout, sandboxWorkingDir } = extractCwdSentinel(rawStdout);
		const { cleaned: cleanCombined } = extractCwdSentinel(combinedChunks.join(""));

		const hostWorkingDir = sandboxWorkingDir
			? sandboxMountToHostPath(sandboxWorkingDir, config)
			: undefined;

		return {
			stdout: cleanStdout,
			stderr: rawStderr,
			combinedOutput: cleanCombined,
			exitCode: cancelled || timedOut ? undefined : exitCode,
			cancelled,
			...(timedOut ? { timedOut: true } : {}),
			...(hostWorkingDir ? { workingDir: hostWorkingDir } : {}),
		};
	} finally {
		if (timer) clearTimeout(timer);
		if (options.signal) options.signal.removeEventListener("abort", onAbort);
	}
}

export class WslBwrapBackend implements SandboxBackend {
	readonly id = "wsl-bwrap";
	readonly displayName = "WSL2 + Bubblewrap (bwrap)";

	async preflight(config: SandboxSessionConfig, signal?: AbortSignal): Promise<SandboxPreflightResult> {
		if (process.platform !== "win32") {
			return {
				ok: false,
				reason: "The wsl-bwrap backend requires a Windows host with WSL2.",
				remediation: "Use the 'linux-bwrap' backend on native Linux.",
			};
		}

		const distroArgs = config.wslDistro ? ["-d", config.wslDistro] : [];
		const wslWorkspace = toWslLinuxPath(config.cwd);
		const probeScript = `command -v bwrap >/dev/null 2>&1 || exit 42; test -d ${JSON.stringify(wslWorkspace)} || exit 43`;

		try {
			const proc = Bun.spawn(["wsl.exe", ...distroArgs, "--cd", "/", "--exec", "/bin/sh", "-c", probeScript], {
				stdin: "ignore",
				stdout: "pipe",
				stderr: "pipe",
			});
			if (signal) {
				signal.addEventListener("abort", () => proc.kill(), { once: true });
			}
			const exitCode = await proc.exited;
			if (exitCode === 0) {
				return { ok: true };
			}
			if (exitCode === 42) {
				const distroFlag = config.wslDistro ? `-d ${config.wslDistro} ` : "";
				return {
					ok: false,
					reason: `Bubblewrap ('bwrap') is not installed in WSL${config.wslDistro ? ` (${config.wslDistro})` : ""}.`,
					remediation: `Run: wsl ${distroFlag}-u root -- bash -lc "apt-get update && apt-get install -y bubblewrap"`,
				};
			}
			if (exitCode === 43) {
				return {
					ok: false,
					reason: `Workspace path "${config.cwd}" (${wslWorkspace}) is not accessible inside WSL.`,
					remediation: "Ensure the drive containing your project is mounted under /mnt in WSL.",
				};
			}
			const stderrText = stripWslMountWarnings(await new Response(proc.stderr).text()).trim();
			return {
				ok: false,
				reason: `WSL preflight failed (exit ${exitCode})${stderrText ? `: ${stderrText}` : ""}.`,
				remediation: "Verify WSL2 is installed and running (`wsl --status`).",
			};
		} catch (err) {
			return {
				ok: false,
				reason: `Failed to execute wsl.exe: ${err instanceof Error ? err.message : String(err)}`,
				remediation: "Install WSL2 (`wsl --install`) and bubblewrap (`sudo apt install bubblewrap`).",
			};
		}
	}

	toSandboxPath(hostPath: string, config: SandboxSessionConfig): string {
		return hostPathToSandboxMount(hostPath, config);
	}

	toHostPath(sandboxPath: string, config: SandboxSessionConfig): string {
		return sandboxMountToHostPath(sandboxPath, config);
	}

	async runCommand(req: SandboxCommandRequest, config: SandboxSessionConfig): Promise<SandboxCommandResult> {
		const linuxWorkspacePath = toWslLinuxPath(config.cwd);
		const linuxAdditionalDirs = config.additionalDirectories.map(toWslLinuxPath);
		const sandboxCwd = this.toSandboxPath(req.cwd || config.cwd, config);
		const wrappedCommand = wrapCommandWithCwdProbe(req.command);

		const bwrapArgs = buildBwrapArgv({
			linuxWorkspacePath,
			linuxAdditionalDirs,
			sandboxCwd,
			command: wrappedCommand,
			env: req.env,
			config,
		});

		const distroArgs = config.wslDistro ? ["-d", config.wslDistro] : [];
		return spawnSandboxedProcess(
			"wsl.exe",
			[...distroArgs, "--cd", "/", "--exec", "bwrap", ...bwrapArgs],
			{
				timeoutMs: req.timeoutMs,
				signal: req.signal,
				onChunk: req.onChunk,
				filterStderrNoise: true,
			},
			config,
		);
	}
}

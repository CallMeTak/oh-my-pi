/**
 * Native Linux Bubblewrap (`linux-bwrap`) Sandbox Backend.
 *
 * Uses the same `buildBwrapArgv` namespace/mount isolation directly on Linux or inside WSL2.
 */
import * as path from "node:path";
import type {
	SandboxBackend,
	SandboxCommandRequest,
	SandboxCommandResult,
	SandboxPreflightResult,
	SandboxSessionConfig,
} from "../types";
import { buildBwrapArgv } from "./bwrap-args";
import {
	hostPathToSandboxMount,
	sandboxMountToHostPath,
	spawnSandboxedProcess,
	wrapCommandWithCwdProbe,
} from "./wsl-bwrap";

export class LinuxBwrapBackend implements SandboxBackend {
	readonly id = "linux-bwrap";
	readonly displayName = "Linux Bubblewrap (bwrap)";

	async preflight(_config: SandboxSessionConfig): Promise<SandboxPreflightResult> {
		if (process.platform !== "linux") {
			return {
				ok: false,
				reason: `The linux-bwrap backend requires Linux (current platform: ${process.platform}).`,
				remediation: "Use 'wsl-bwrap' on Windows.",
			};
		}
		const bwrapPath = Bun.which("bwrap");
		if (!bwrapPath) {
			return {
				ok: false,
				reason: "Bubblewrap ('bwrap') was not found on PATH.",
				remediation: "Install bubblewrap (e.g. `sudo apt-get install -y bubblewrap`).",
			};
		}
		return { ok: true };
	}

	toSandboxPath(hostPath: string, config: SandboxSessionConfig): string {
		return hostPathToSandboxMount(hostPath, config);
	}

	toHostPath(sandboxPath: string, config: SandboxSessionConfig): string {
		return sandboxMountToHostPath(sandboxPath, config);
	}

	async runCommand(req: SandboxCommandRequest, config: SandboxSessionConfig): Promise<SandboxCommandResult> {
		const linuxWorkspacePath = path.resolve(config.cwd);
		const linuxAdditionalDirs = config.additionalDirectories.map(dir => path.resolve(dir));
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

		return spawnSandboxedProcess(
			"bwrap",
			bwrapArgs,
			{
				timeoutMs: req.timeoutMs,
				signal: req.signal,
				onChunk: req.onChunk,
				filterStderrNoise: false,
			},
			config,
		);
	}
}

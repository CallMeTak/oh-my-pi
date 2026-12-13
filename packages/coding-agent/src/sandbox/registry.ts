/**
 * Extensible SandboxBackend Registry.
 *
 * Allows built-in backends (`wsl-bwrap`, `linux-bwrap`) and custom/plugin backends
 * (e.g. Docker, HCS, SSH) to be registered and resolved by ID.
 */
import { DockerSandboxBackend } from "./backends/docker";
import { LinuxBwrapBackend } from "./backends/linux-bwrap";
import { WslBwrapBackend } from "./backends/wsl-bwrap";
import type { SandboxBackend } from "./types";

const backends = new Map<string, SandboxBackend>();

/**
 * Register a sandbox backend implementation.
 * Overwrites any existing backend with the same `id` so extensions/tests can replace built-ins.
 */
export function registerSandboxBackend(backend: SandboxBackend): void {
	if (!backend.id || !backend.id.trim()) {
		throw new Error("SandboxBackend must have a non-empty id.");
	}
	backends.set(backend.id, backend);
}

/** Unregister a sandbox backend by id (primarily for tests). */
export function unregisterSandboxBackend(id: string): boolean {
	return backends.delete(id);
}

/** Look up a registered sandbox backend by id. */
export function getSandboxBackend(id: string): SandboxBackend | undefined {
	ensureBuiltinBackendsRegistered();
	return backends.get(id);
}

/** List all registered sandbox backends. */
export function listSandboxBackends(): SandboxBackend[] {
	ensureBuiltinBackendsRegistered();
	return [...backends.values()];
}

/** Resolve the platform's default backend id (`wsl-bwrap` on Windows, `linux-bwrap` on Linux). */
export function resolveDefaultSandboxBackendId(platform: NodeJS.Platform = process.platform): string {
	return platform === "win32" ? "wsl-bwrap" : "linux-bwrap";
}

/**
 * Resolve a backend by id or `"auto"`. Throws a descriptive error if unknown.
 */
export function resolveSandboxBackend(
	idOrAuto: string = "auto",
	platform: NodeJS.Platform = process.platform,
): SandboxBackend {
	ensureBuiltinBackendsRegistered();
	const effectiveId = !idOrAuto || idOrAuto === "auto" ? resolveDefaultSandboxBackendId(platform) : idOrAuto;
	const backend = backends.get(effectiveId);
	if (!backend) {
		const available = [...backends.keys()].join(", ") || "none";
		throw new Error(`Unknown sandbox backend "${effectiveId}". Available backends: ${available}`);
	}
	return backend;
}

let builtinsRegistered = false;
function ensureBuiltinBackendsRegistered(): void {
	if (builtinsRegistered) return;
	builtinsRegistered = true;
	registerSandboxBackend(new WslBwrapBackend());
	registerSandboxBackend(new LinuxBwrapBackend());
	registerSandboxBackend(new DockerSandboxBackend());
}

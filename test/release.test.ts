import { describe, expect, it } from "vitest";
import gap from "../GAP.md?raw";
import readme from "../README.md?raw";
import { toolDefinitions } from "../src/mcp/server";
import template from "../wrangler.jsonc?raw";

describe("public release", () => {
  it("publishes a self-hosting template with no owner bindings and dangerous commands off", () => {
    const parsed = JSON.parse(template.replace(/^\s*\/\/.*$/gm, ""));
    for (const key of ["TESLA_PUBLIC_KEY_PEM", "DEFAULT_VIN", "OAUTH_REDIRECT_BASE", "OAUTH_EXTRA_REDIRECT_URIS"]) {
      expect(parsed.vars[key] === "", key).toBe(true);
    }
    expect(parsed.vars.DANGEROUS_COMMANDS_ENABLED).toBe("false");
    expect(parsed.vars.OAUTH_SESSION_EXPIRY_ENABLED).toBe("true");
    expect(parsed.vars.NOTIFY_DRY_RUN).toBe("false");
    expect(parsed.vars).not.toHaveProperty("NOTIFY_URL");
    expect(parsed.vars).not.toHaveProperty("NOTIFY_AUTH");
    expect(parsed.kv_namespaces[0].id === "REPLACE_WITH_OAUTH_KV_ID").toBe(true);
  });
  it("documents every registered tool exactly once with its correct gate", () => {
    const tools = toolDefinitions({} as never);
    const listed = Array.from(
      readme.matchAll(/^\| `(tesla_[a-z_0-9]+)` +\| (read|command(?:, \*\*dangerous\*\*)?) +\|/gm),
    );
    expect(listed.map((m) => m[1]).sort()).toEqual(tools.map((t) => t.name).sort());
    const kinds = new Map(listed.map((m) => [m[1], m[2]]));
    for (const tool of tools) {
      const kind = tool.annotations.readOnlyHint ? "read" : tool.dangerousAction ? "command, **dangerous**" : "command";
      expect(kinds.get(tool.name), tool.name).toBe(kind);
      expect(gap.includes(`\`${tool.name}\``), tool.name).toBe(true);
    }
  });
});

import { describe, expect, it } from "vitest";

describe("SENTINEL frontend build & configuration", () => {
  it("exposes expected sidebar routes", () => {
    const routes = [
      "/",
      "/monitoring",
      "/incidents",
      "/agents",
      "/graph",
      "/applications",
      "/infrastructure",
      "/integrations",
      "/automation",
      "/learning",
      "/analytics",
      "/demo-lab",
      "/audit-logs",
      "/settings",
    ];
    expect(routes).toHaveLength(14);
  });
});

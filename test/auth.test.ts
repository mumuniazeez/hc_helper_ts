import express from "express";
import request from "supertest";
import { http, HttpResponse } from "msw";
import { describe, it, expect } from "vitest";
import { server } from "./setup.js";
import { createAuth } from "../src/auth/index.js";
import type { HcConfig } from "../src/config.js";

const config: Pick<HcConfig, "hca"> = {
  hca: {
    clientId: "id",
    clientSecret: "secret",
    redirectUri: "http://localhost:3000/callback",
    baseUrl: "https://auth.hackclub.com",
    session: { cookieName: "test-state", secret: "", secure: false },
  },
};

function makeApp() {
  const app = express();
  const auth = createAuth(config as any);

  // handle error properly
  app.use((err: any, _req: any, res: any, _next: any) =>
    res.status(err.status ?? 500).json({ code: err.code }),
  );

  app.get("/login", (req, res) =>
    auth.handleLogin(req, res, { email: true }, false),
  );
  app.get("/login/callback", async (req, res, next) => {
    try {
      res.json(await auth.handleLoginCallback(req, res));
    } catch (error) {
      next(error);
    }
  });

  return app;
}

describe("auth flow", () => {
  it("redirects to HCA with a state and sets the state cookie", async () => {
    const res = await request(makeApp()).get("/login");
    expect(res.status).toBe(200);
    const url = new URL(res.body.url);
    expect(url.origin).toBe("https://auth.hackclub.com");
    expect(url.searchParams.get("scope")).toBe("email");
    expect(url.searchParams.get("state")).toBeTruthy();
    expect(res.headers["set-cookie"]).toBeDefined();
  });
});

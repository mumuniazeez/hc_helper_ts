import { z } from "zod";
import type { HcConfig } from "../config.js";
import type {
  Request as ExpressRequest,
  Response as ExpressResponse,
} from "express";
import {
  createOAuthState,
  validateOAuthState,
  HttpError,
  HttpErrorCode,
} from "../lib/index.js";

export interface HCAOAuthScope {
  openid?: boolean;
  profile?: boolean;
  email?: boolean;
  name?: boolean;
  slack_id?: boolean;
  verification_status?: boolean;
  /** Requires permission from HQ to use */
  basic_info?: boolean;
  /** Requires permission from HQ to use */
  address?: boolean;
  /** Requires permission from HQ to use */
  legal_name?: boolean;
  /** Requires permission from HQ to use */
  phone?: boolean;
}

type LoginResult<R extends boolean> = R extends true ? void : { url: string };

const tokenResponseSchema = z.object({
  access_token: z.string(),
  token_type: z.string().optional(),
  expires_in: z.number().optional(),
  refresh_token: z.string().optional(),
});
export type HCATokenResponse = z.infer<typeof tokenResponseSchema>;

export interface HcHelperAuth {
  handleLogin: <R extends boolean = true>(
    req: ExpressRequest,
    res: ExpressResponse,
    scope: HCAOAuthScope,
    redirect?: R,
  ) => LoginResult<R>;
  handleLoginCallback: (
    req: ExpressRequest,
    res: ExpressResponse,
  ) => Promise<HCATokenResponse>;
}

const buildScopeString = (scope: HCAOAuthScope): string =>
  Object.entries(scope)
    .filter(([, enabled]) => enabled)
    .map(([name]) => name)
    .join(" ");

export const createAuth = (config: HcConfig): HcHelperAuth => {
  const { clientId, clientSecret, redirectUri, baseUrl, session } = config.hca;
  const cookieName = session.cookieName; // default lives in the zod schema

  function handleLogin<R extends boolean = true>(
    req: ExpressRequest,
    res: ExpressResponse,
    scope: HCAOAuthScope,
    redirect?: R,
  ): LoginResult<R> {
    const state = createOAuthState(res, cookieName!);
    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: buildScopeString(scope),
      state,
    });
    const url = `${baseUrl}/oauth/authorize?${params}`;

    if (redirect ?? true) {
      res.redirect(url);
      return undefined as LoginResult<R>;
    }
    return { url } as LoginResult<R>;
  }

  async function handleLoginCallback(
    req: ExpressRequest,
    res: ExpressResponse,
  ): Promise<HCATokenResponse> {
    const { code, state, error } = req.query;

    if (typeof error === "string") {
      throw new HttpError(
        400,
        HttpErrorCode.OAuthExchangeFailed,
        `Authorization failed: ${error}`,
      );
    }
    if (typeof code !== "string" || typeof state !== "string") {
      throw new HttpError(
        400,
        HttpErrorCode.MissingOAuthCode,
        "code and state are required",
      );
    }

    validateOAuthState(req, res, cookieName!, state);

    const oauthRes = await fetch(`${baseUrl}/oauth/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
        code,
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (!oauthRes.ok) {
      throw new HttpError(
        oauthRes.status >= 500 ? 502 : 400,
        HttpErrorCode.OAuthExchangeFailed,
        `Failed to exchange code for token: ${oauthRes.status}`,
      );
    }

    const parsed = tokenResponseSchema.safeParse(await oauthRes.json());
    if (!parsed.success) {
      throw new HttpError(
        502,
        HttpErrorCode.OAuthExchangeFailed,
        "Unexpected token response",
      );
    }
    return parsed.data;
  }

  return { handleLogin, handleLoginCallback };
};

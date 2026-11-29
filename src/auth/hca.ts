import type { HcConfig } from "../config.js";
import type { Request, Response } from "express";
import {
  createOAuthState,
  validateOAuthState,
  HttpError,
  HttpErrorCode,
} from "../lib/index.js";

type HCAOAuthScope = {
  openid: boolean;
  profile: boolean;
  email: boolean;
  name: boolean;
  slack_id: boolean;
  verification_status: boolean;

  /** Requires permission from HQ to use */
  basic_info: boolean;
  /** Requires permission from HQ to use */
  address: boolean;
  /** Requires permission from HQ to use */
  legal_name: true;
  /** Requires permission from HQ to use */
  phone: true;
};

type LoginResult<R extends boolean> = R extends true ? void : { url: string };

interface HcHHelperAuth {
  handleLogin: <R extends boolean = true>(
    req: Request,
    res: Response,
    scope: HCAOAuthScope,
    redirect?: R,
  ) => LoginResult<R>;
  handleLoginCallback: (req: Request, res: Response) => void;
}

export const createAuth = (config: HcConfig): HcHHelperAuth => {
  const HCA_CLIENT_ID = config.hca.clientId;
  const HCA_CLIENT_SECRET = config.hca.clientSecret;
  const HCA_REDIRECT_URI = config.hca.redirectUri;

  const buildScopeString = (scope: HCAOAuthScope): string => {
    return `${scope.email ? "email" : ""} ${scope.name ? "name" : ""} ${scope.verification_status ? "verification_status" : ""} ${scope.slack_id ? "slack_id" : ""} ${scope.basic_info ? "basic_info" : ""} ${scope.address ? "address" : ""} ${scope.openid ? "openid" : ""} ${scope.legal_name ? "legal_name" : ""} ${scope.phone ? "phone" : ""} ${scope.profile ? "profile" : ""}`;
  };

  return {
    handleLogin: (req, res, scope, redirect) => {
      const state = createOAuthState(
        res,
        config.hca.session.cookieName || "_Host-HCA-session",
      );
      const params = new URLSearchParams({
        client_id: HCA_CLIENT_ID,
        redirect_uri: HCA_REDIRECT_URI,
        response_type: "code",
        scope: buildScopeString(scope),
        state,
      });

      const url = `https://auth.hackclub.com/oauth/authorize?${params}`;

      if (redirect ?? true) {
        res.redirect(url);
        return undefined as LoginResult<typeof redirect & boolean>;
      }
      return { url } as LoginResult<typeof redirect & boolean>;
    },

    handleLoginCallback: async (req, res) => {
      const { code, state } = req.params;
      validateOAuthState(
        req,
        res,
        config.hca.session.cookieName || "_Host-HCA-session",
        state as string,
      );

      //   if (!code) return res.status(400).json({ message: "Bad Request" });
      if (!code)
        throw new HttpError(
          400,
          HttpErrorCode.MissingOAuthCode,
          "code is required",
        );

      const reqBody = {
        client_id: HCA_CLIENT_ID,
        redirect_uri: HCA_REDIRECT_URI,
        client_secret: HCA_CLIENT_SECRET,
        code,
        grant_type: "authorization_code",
      };

      const oauthRes = await fetch("https://auth.hackclub.com/oauth/token", {
        method: "POST",
        body: JSON.stringify(reqBody),
        headers: { "Content-Type": "application/json" },
      });

      if (oauthRes.status !== 200)
        throw new HttpError(
          500,
          HttpErrorCode.OAuthExchangeFailed,
          `Failed to exchange code for token: ${oauthRes.status} ${oauthRes.statusText}`,
        );

      const responseData: { access_token: string } = await oauthRes.json();

      return { access_token: responseData.access_token };
    },
  };
};

import type { HcConfig } from "../config.js";
import type { Request, Response } from "express";
import { randomBytes } from "node:crypto";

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
  const HCA_SECRET = config.hca.clientSecret;
  const HCA_REDIRECT_URI = config.hca.redirectUri;

  const buildScopeString = (scope: HCAOAuthScope): string => {
    return `${scope.email ? "email" : ""} ${scope.name ? "name" : ""} ${scope.verification_status ? "verification_status" : ""} ${scope.slack_id ? "slack_id" : ""} ${scope.basic_info ? "basic_info" : ""} ${scope.address ? "address" : ""} ${scope.openid ? "openid" : ""} ${scope.legal_name ? "legal_name" : ""} ${scope.phone ? "phone" : ""} ${scope.profile ? "profile" : ""}`;
  };

  const createOAuthState = (res: Response, cookieName: string): string => {
    const state = randomBytes(32).toString("hex");
    // TODO: set cookies option
    res.cookie(cookieName, state, {});
    return state;
  };

  const validateOAuthState = (
    req: Request,
    res: Response,
    cookieName: string,
    state: string | undefined,
  ): void => {
    const cookieState = req.cookies?.[cookieName];
    // TODO: add cookies option
    res.clearCookie(cookieName, {});

    if (
      typeof cookieState !== "string" ||
      typeof state !== "string" ||
      !cookieState ||
      !state
    ) {
    }
  };

  //   https://auth.hackclub.com/oauth/authorize?client_id=client_id&redirect_uri=redirect_uri&response_type=code&scope=email
  return {
    handleLogin: (req, res, scope, redirect) => {
      const state = createOAuthState(
        res,
        config.session?.cookieName || "something",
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

    handleLoginCallback: (req, res) => {
      const { code, state } = req.params;
    },
  };
};

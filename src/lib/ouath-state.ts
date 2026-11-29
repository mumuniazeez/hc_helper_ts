import type { Request, Response } from "express";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { HttpError, HttpErrorCode } from "../lib/error.js";

export const createOAuthState = (res: Response, cookieName: string): string => {
  const state = randomBytes(32).toString("hex");
  // TODO: set cookies option
  res.cookie(cookieName, state, {});
  return state;
};

export const validateOAuthState = (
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
    //   throw res.status(403).json({ message: "Invalid OAuth state" });
    throw new HttpError(
      403,
      HttpErrorCode.InvalidOAuthState,
      "Invalid OAuth state",
    );
  }

  const expected = Buffer.from(cookieState);
  const received = Buffer.from(state);
  if (
    expected.length !== received.length ||
    !timingSafeEqual(expected, received)
  ) {
    throw new HttpError(
      403,
      HttpErrorCode.InvalidOAuthState,
      "Invalid OAuth state",
    );
  }
};

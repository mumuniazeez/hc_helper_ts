export enum HttpErrorCode {
  InvalidOAuthState = "INVALID_OAUTH_STATE",
  MissingOAuthCode = "MISSION_OAUTH_CODE",
  OAuthExchangeFailed = "OAUTH_EXCHANGE_FAILED",
}

export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: HttpErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

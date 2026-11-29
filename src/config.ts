import { z } from "zod";

export const configSchema = z.object({
  hca: z.object({
    baseUrl: z.url(),
    clientId: z.string(),
    clientSecret: z.string(),
    redirectUri: z.url(),
    session: z.object({
      secret: z.string(),
      cookieName: z.string().default("__Host-HCA-session"),
      secure: z.boolean().default(true),
    }),
  }),
  hackatime: z.object({
    baseUrl: z.url(),
    clientId: z.string(),
    clientSecret: z.string(),
    redirectUri: z.url(),
    session: z.object({
      secret: z.string(),
      cookieName: z.string().default("__Host-Hackatime-session"),
      secure: z.boolean().default(true),
    }),
  }),
  airtable: z.object({ apiKey: z.string(), baseId: z.string() }),
});

export type HcConfig = z.input<typeof configSchema>;

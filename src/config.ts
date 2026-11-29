import { z } from "zod";

export const configSchema = z.object({
  baseUrl: z.url(),
  hca: z.object({
    clientId: z.string(),
    clientSecret: z.string(),
    redirectUri: z.url(),
    session: z.object({
      secret: z.string(),
      cookieName: z.string().default("_Host-HCA-session"),
      secure: z.boolean().default(true),
    }),
  }),
  hackatime: z.object({
    clientId: z.string(),
    clientSecret: z.string(),
    redirectUri: z.url(),
    session: z.object({
      secret: z.string(),
      cookieName: z.string().default("_Host-Hackatime-session"),
      secure: z.boolean().default(true),
    }),
  }),
  airtable: z.object({ apiKey: z.string(), baseId: z.string() }),
});

export type HcConfig = z.input<typeof configSchema>;

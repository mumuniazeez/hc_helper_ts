import { z } from "zod";

export const configSchema = z.object({
  baseUrl: z.url(),
  hca: z.object({
    clientId: z.string(),
    clientSecret: z.string(),
    redirectUri: z.url(),
  }),
  hackatime: z.object({
    clientId: z.string(),
    clientSecret: z.string(),
    redirectUri: z.url(),
  }),
  airtable: z.object({ apiKey: z.string(), baseId: z.string() }),
  session: z
    .object({
      secret: z.string(),
      cookieName: z.string().default("_Host-session"),
      secure: z.boolean().default(true),
    })
    .optional(),
});

export type HcConfig = z.input<typeof configSchema>;

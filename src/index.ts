import { createAuth } from "./auth/hca.js";
import { configSchema, type HcConfig } from "./config.js";

interface HCHelper {
  auth: ReturnType<typeof createAuth>;
}

export function createHelper(config: HcConfig): HCHelper {
  const data = configSchema.parse(config);

  return {
    auth: createAuth(config),
  };
}

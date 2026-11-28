import { configSchema, type HcConfig } from "./config.js";

export function createHelper(config: HcConfig) {
  const data = configSchema.parse(config);
}

import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "veyon-mobile-cloud",
    entrypoint,
    compatibilityDate: "2026-12-18",
    observability: {
      enabled: true
    },
    env: {
      DEVICE_RELAY: bindings.durableObject({
        worker: "veyon-mobile-cloud",
        exportName: "DeviceRelay"
      })
    },
    exports: {
      DeviceRelay: exports.durableObject({
        storage: "sqlite"
      })
    }
  }
});

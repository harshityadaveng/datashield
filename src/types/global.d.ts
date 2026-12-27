import type { DataShieldApi } from "../../electron/types/shared";

declare global {
  interface Window {
    dataShield?: DataShieldApi;
  }
}

export {};

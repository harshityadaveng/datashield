import React from "react";
import { PendingPhaseNotice } from "../components/common/PendingPhaseNotice";

export const NetworkGuard: React.FC = () => (
  <PendingPhaseNotice
    moduleName="Network Guard"
    phase={4}
    summary="Outbound TCP/UDP connection monitoring tied to running processes via Windows IP Helper APIs."
    plannedCapabilities={[
      "Live outbound connection table with process name, PID, executable path, remote IP, port, protocol, and state",
      "First-seen / last-seen tracking and duration where measurable",
      "Alerts for new applications making outbound connections and repeated destinations",
      "Configurable local allowlist and blocklist",
    ]}
    limitations={[
      "A TCP connection alone does NOT prove data was transferred or exfiltrated.",
      "DataShield does not decrypt or inspect HTTPS payloads.",
      "Requires Windows IP Helper APIs on Windows 10/11 (not active in Phase 1).",
    ]}
  />
);

import React from "react";
import { PendingPhaseNotice } from "../components/common/PendingPhaseNotice";

export const ProtectionCenter: React.FC = () => (
  <PendingPhaseNotice
    moduleName="Protection Center"
    phase={6}
    summary="User-approved response workflows and explicit Windows Firewall outbound rule management."
    plannedCapabilities={[
      "Alert review queue with Allow, Block, Ignore, Investigate, and Dismiss actions",
      "Preview exact proposed outbound Windows Firewall rule before creation",
      "Full local audit log of created and removed rules",
      "Read-only Windows Defender status reporting",
    ]}
    limitations={[
      "No firewall rule is ever created silently without explicit user approval.",
      "DataShield never disables Windows Defender or Windows Firewall.",
      "DataShield never deletes personal files automatically.",
    ]}
  />
);

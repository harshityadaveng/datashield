import React from "react";
import { PendingPhaseNotice } from "../components/common/PendingPhaseNotice";

export const SecurityReports: React.FC = () => (
  <PendingPhaseNotice
    moduleName="Security Reports"
    phase={7}
    summary="Generate local redacted PDF, CSV, and JSON reports for security events, file activity, network activity, secret scans, and investigations."
    plannedCapabilities={[
      "Export redacted File Guard, Network Guard, Secret Scanner, and Investigation summaries",
      "CSV, JSON, and formatted PDF output stored locally on disk",
    ]}
    limitations={[
      "Reports are generated locally and never transmitted anywhere.",
      "Raw credentials and plaintext secrets are strictly redacted from all exports.",
    ]}
  />
);

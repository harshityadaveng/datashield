import React from "react";
import { PendingPhaseNotice } from "../components/common/PendingPhaseNotice";

export const Investigations: React.FC = () => (
  <PendingPhaseNotice
    moduleName="Leak Investigation Engine"
    phase={5}
    summary="Correlate file activity, process launches, outbound connections, Windows audit events, and secret findings into evidence-based incident timelines."
    plannedCapabilities={[
      "Incident timelines separating directly observed facts from inferred correlations",
      "Confidence scoring: Confirmed Evidence, Strong Correlation, Weak Correlation, Insufficient Evidence",
      "Involved file paths, process details, destination IP/domain, notes, and resolution status",
    ]}
    limitations={[
      "Opening a sensitive file and later connecting to the internet does NOT prove exfiltration.",
      "Missing evidence is never fabricated or guessed.",
    ]}
  />
);

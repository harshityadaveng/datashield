import React from "react";
import { PendingPhaseNotice } from "../components/common/PendingPhaseNotice";

export const ApplicationMonitor: React.FC = () => (
  <PendingPhaseNotice
    moduleName="Application Monitor"
    phase={4}
    summary="Inspect running processes, executable paths, publisher signatures, resource usage, and associated network sockets."
    plannedCapabilities={[
      "Searchable and filterable running process inventory",
      "Windows Authenticode / publisher signature verification where available",
      "CPU and memory snapshots correlated with observed connections",
      "First-observed history stored locally in SQLite",
    ]}
    limitations={[
      "DataShield never classifies every unsigned executable as malware.",
      "DataShield never silently terminates unfamiliar processes.",
    ]}
  />
);

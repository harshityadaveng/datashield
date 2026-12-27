import React from "react";
import { PendingPhaseNotice } from "../components/common/PendingPhaseNotice";

export const SecretScanner: React.FC = () => (
  <PendingPhaseNotice
    moduleName="Secret Scanner"
    phase={3}
    summary="Local-only credential, API key, JWT, private key, and .env scanner with strict redaction and zero plaintext storage."
    plannedCapabilities={[
      "Scan selected files, folders, project directories, and Git repositories locally",
      "Real-time progress reporting with cancellation support",
      "Detect API keys, cloud tokens, GitHub tokens, private keys, JWT secrets, and database credentials",
      "Store only finding type, file path, line number, redacted preview, severity, and timestamp",
    ]}
    limitations={[
      "Browser credential databases are explicitly skipped.",
      "Binary and oversized files are skipped safely.",
      "Scanned files and secrets never leave your machine.",
    ]}
  />
);

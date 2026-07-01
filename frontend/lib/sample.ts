import type { Alert } from "./types";

// A small fallback so the UI renders even with the backend offline (e.g. a static preview).
export const SAMPLE_ALERTS: Alert[] = [
  { id: "a3", source: "siem", title: "Periodic beacon to command and control domain", description: "Host establishing periodic callback to evil-c2.example.", host: "payments-api-1", domain: "evil-c2.example" },
  { id: "a2", source: "edr", title: "Ransomware encrypting files on fileserver", description: "Ransom note dropped; vssadmin used to delete shadow copy backups.", host: "hr-fileserver" },
  { id: "a4", source: "edr", title: "Mimikatz credential dumping on domain controller", description: "lsass access consistent with sekurlsa dumping.", host: "dc01", process: "mimikatz.exe" },
  { id: "a25", source: "idp", title: "Impossible travel sign-in for valid account", description: "Anomalous login from a new country.", host: "hr-fileserver", user: "carol" },
  { id: "a14", source: "email-gw", title: "Simulated phishing during authorized test", description: "Approved red team exercise; sanctioned scan.", host: "laptop-3391" },
];

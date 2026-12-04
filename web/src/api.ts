export interface ScanFinding {
  rule: string;
  severity: "HIGH" | "MEDIUM";
  match_preview: string;
  start: number;
  end: number;
}

export interface ScanResponse {
  verdict: "BLOCKED" | "REDACTED" | "PASS" | "BYPASSED";
  firewall_enabled: boolean;
  findings: ScanFinding[];
  sanitized_text: string;
  redaction_count: number;
}

export class ShieldPromptClient {
  constructor(private readonly baseUrl = "http://127.0.0.1:8002") {}

  async scan(text: string, firewall_enabled = true): Promise<ScanResponse> {
    const r = await fetch(`${this.baseUrl}/api/v1/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, firewall_enabled }),
    });
    if (!r.ok) throw new Error(`Scan API failed: ${r.status}`);
    return r.json();
  }
}

import type { Channel } from "@tauri-apps/api/core";
import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";

import type { Language } from "@/i18n";
import {
  commands,
  type CveRecord,
  type Finding,
  type FindingStatus,
  type LocalizedText,
  type RiskLevel,
  type SecurityRule,
  type Severity,
  type VulnRefreshEvent,
} from "@/lib/bindings";
import { useStreamingOperation } from "@/lib/operation";

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

/** Rank for sorting, most severe = highest. */
export function severityRank(s: Severity): number {
  return SEVERITIES.length - SEVERITIES.indexOf(s);
}

/** Tailwind classes per severity (badges, score). */
export const SEVERITY_CLASS: Record<Severity, string> = {
  critical: "border-transparent bg-red-600 text-white",
  high: "border-transparent bg-orange-500 text-white",
  medium: "border-transparent bg-amber-400 text-amber-950",
  low: "border-transparent bg-sky-500/15 text-sky-700 dark:text-sky-300",
  info: "border-border bg-transparent text-muted-foreground",
};

export const RISK_CLASS: Record<RiskLevel, string> = {
  none: "text-emerald-600",
  low: "text-sky-600",
  medium: "text-amber-500",
  high: "text-orange-500",
  critical: "text-red-600",
};

export function localized(text: LocalizedText, language: Language | string): string {
  return language === "cs" ? text.cs : text.en;
}

const SECURITY_KEYS = ["findings", "securitySummary", "hostFindings", "vulnStatus", "cveDetails"];

/** Refetch everything that depends on findings or vulnerability data. */
export function invalidateSecurity(client: QueryClient) {
  for (const key of SECURITY_KEYS) {
    void client.invalidateQueries({ queryKey: [key] });
  }
}

export function useFindings(includeResolved: boolean) {
  return useQuery({
    queryKey: ["findings", includeResolved],
    queryFn: () => commands.listFindings(includeResolved),
  });
}

export function useHostFindings(ip: string) {
  return useQuery({
    queryKey: ["hostFindings", ip],
    queryFn: () => commands.hostFindings(ip),
  });
}

export function useSecuritySummary() {
  return useQuery({
    queryKey: ["securitySummary"],
    queryFn: () => commands.securitySummary(),
  });
}

/** Rule texts never change while the app runs. */
export function useSecurityRules() {
  return useQuery({
    queryKey: ["securityRules"],
    queryFn: async () => {
      const rules = await commands.securityRules();
      return new Map<string, SecurityRule>(rules.map((r) => [r.id, r]));
    },
    staleTime: Infinity,
  });
}

export function useVulnStatus() {
  return useQuery({
    queryKey: ["vulnStatus"],
    queryFn: () => commands.vulnerabilityDataStatus(),
  });
}

/** CVE details are loaded only when a finding is opened. */
export function useCveDetails(ids: string[]) {
  return useQuery({
    queryKey: ["cveDetails", ids],
    queryFn: () => commands.cveDetails(ids),
    enabled: ids.length > 0,
  });
}

export function useSetFindingStatus() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, status }: { id: number; status: FindingStatus }) => commands.setFindingStatus(id, status),
    onSettled: () => invalidateSecurity(client),
  });
}

const startRefresh = (channel: Channel<VulnRefreshEvent>) => commands.startVulnerabilityRefresh(channel);

export function useVulnRefresh() {
  return useStreamingOperation(startRefresh);
}

export function latestRefreshProgress(events: VulnRefreshEvent[]): { done: number; total: number } | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    if (e.type === "progress") return { done: e.done, total: e.total };
  }
  return null;
}

/** Same rule as the backend: counts for a scan of a server. */
export function relevantForServer(cve: CveRecord): boolean {
  return cve.component !== "client" && !cve.disputed && !cve.distributionOnly;
}

/** Open = counts towards the risk score. */
export function isOpen(f: Finding): boolean {
  return f.status === "new" || f.status === "confirmed";
}

export const NVD_CVE_URL = "https://nvd.nist.gov/vuln/detail/";

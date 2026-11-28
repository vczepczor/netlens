import { useState, type ReactNode } from "react";
import { ArrowRight, Info, Minus, Plus, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { Finding, HostChange, PortChange, ScanDiff, ScanRecord, SecurityRule } from "@/lib/bindings";
import { formatDateTime, serviceLabelText, useScanDiff, useScanHistory, type ScanKind } from "@/lib/history";
import { localized, useSecurityRules } from "@/lib/security";
import { cn } from "@/lib/utils";

type Tone = "added" | "removed" | "changed";

const TONE: Record<Tone, { icon: typeof Plus; className: string }> = {
  added: { icon: Plus, className: "text-emerald-600" },
  removed: { icon: Minus, className: "text-red-600" },
  changed: { icon: RefreshCw, className: "text-amber-500" },
};

function Section({ title, tone, count, children }: { title: string; tone: Tone; count: number; children: ReactNode }) {
  if (count === 0) return null;
  const { icon: Icon, className } = TONE[tone];
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Icon className={cn("size-4", className)} />
          {title} ({count})
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ul className="divide-y text-sm">{children}</ul>
      </CardContent>
    </Card>
  );
}

function Row({ children }: { children: ReactNode }) {
  return <li className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">{children}</li>;
}

function HostRow({ host }: { host: HostChange }) {
  return (
    <Row>
      <span className="font-mono text-xs">{host.ip}</span>
      {host.name && <span>{host.name}</span>}
      {host.vendor && <span className="text-muted-foreground">{host.vendor}</span>}
      {host.mac && <span className="font-mono text-xs text-muted-foreground">{host.mac}</span>}
    </Row>
  );
}

function PortRow({ port }: { port: PortChange }) {
  return (
    <Row>
      <span className="font-mono text-xs">
        {port.ip}:{port.port}/{port.protocol}
      </span>
      <span className="text-muted-foreground">{serviceLabelText(port.service) ?? "—"}</span>
    </Row>
  );
}

function FindingRow({ finding, rules }: { finding: Finding; rules: Map<string, SecurityRule> | undefined }) {
  const { i18n } = useTranslation();
  const rule = rules?.get(finding.ruleId);
  return (
    <Row>
      <SeverityBadge severity={finding.severity} />
      <span className="font-medium">{rule ? localized(rule.title, i18n.language) : finding.ruleId}</span>
      <span className="font-mono text-xs text-muted-foreground">
        {finding.hostIp}
        {finding.port != null && `:${finding.port}`}
      </span>
    </Row>
  );
}

/** Differences of one scan against an earlier scan of the same kind. */
export function ScanChanges({ scan }: { scan: ScanRecord }) {
  const { t, i18n } = useTranslation();
  const [baseId, setBaseId] = useState<number | null>(null);
  const diff = useScanDiff(scan.id, baseId);
  const candidates = useScanHistory(scan.kind as ScanKind);
  const rules = useSecurityRules();

  const others = (candidates.data?.pages.flat() ?? []).filter((s) => s.scan.id !== scan.id);
  const d = diff.data;

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="diff-base">{t("history.changes.compareWith")}</Label>
        <NativeSelect
          id="diff-base"
          className="w-full max-w-xl"
          value={baseId ?? "auto"}
          onChange={(e) => setBaseId(e.target.value === "auto" ? null : Number(e.target.value))}
        >
          <option value="auto">{t("history.changes.auto")}</option>
          {others.map(({ scan: s }) => (
            <option key={s.id} value={s.id}>
              {formatDateTime(s.startedMs, i18n.language)} – {s.target} ({t(`history.status.${s.status}`)})
            </option>
          ))}
        </NativeSelect>
      </div>

      {diff.error != null && <ErrorAlert error={diff.error} />}

      {d && !d.base && <p className="text-sm text-muted-foreground">{t("history.changes.noBase")}</p>}

      {d?.base && (
        <>
          <p className="text-sm">
            {t("history.changes.against")}{" "}
            <Link to={`/history/${d.base.id}`} className="text-primary underline-offset-4 hover:underline">
              {formatDateTime(d.base.startedMs, i18n.language)} – {d.base.target}
            </Link>
          </p>
          {!d.removalsKnown && (
            <p className="flex gap-2 text-sm text-muted-foreground">
              <Info className="mt-0.5 size-4 shrink-0" />
              {t(scan.kind === "ports" ? "history.changes.removalsUnknownPorts" : "history.changes.removalsUnknownHosts")}
            </p>
          )}
          {scan.kind === "ports" && !d.findingsCompared && (
            <p className="flex gap-2 text-sm text-muted-foreground">
              <Info className="mt-0.5 size-4 shrink-0" />
              {t("history.changes.findingsNotCompared")}
            </p>
          )}
          {isEmptyDiff(d) ? (
            <p className="text-sm font-medium" data-testid="no-changes">
              {t("history.changes.none")}
            </p>
          ) : (
            <div className="space-y-4">
              <Section title={t("history.changes.addedHosts")} tone="added" count={d.addedHosts.length}>
                {d.addedHosts.map((h) => (
                  <HostRow key={`${h.ip}-${h.mac}`} host={h} />
                ))}
              </Section>
              <Section title={t("history.changes.missingHosts")} tone="removed" count={d.missingHosts.length}>
                {d.missingHosts.map((h) => (
                  <HostRow key={`${h.ip}-${h.mac}`} host={h} />
                ))}
              </Section>
              <Section title={t("history.changes.movedHosts")} tone="changed" count={d.movedHosts.length}>
                {d.movedHosts.map((m) => (
                  <Row key={`${m.fromIp}-${m.toIp}`}>
                    <span className="font-mono text-xs">{m.fromIp}</span>
                    <ArrowRight className="size-3.5 text-muted-foreground" />
                    <span className="font-mono text-xs">{m.toIp}</span>
                    {m.name && <span>{m.name}</span>}
                    {m.mac && <span className="font-mono text-xs text-muted-foreground">{m.mac}</span>}
                  </Row>
                ))}
              </Section>
              <Section title={t("history.changes.openedPorts")} tone="added" count={d.openedPorts.length}>
                {d.openedPorts.map((p) => (
                  <PortRow key={`${p.ip}-${p.port}-${p.protocol}`} port={p} />
                ))}
              </Section>
              <Section title={t("history.changes.closedPorts")} tone="removed" count={d.closedPorts.length}>
                {d.closedPorts.map((p) => (
                  <PortRow key={`${p.ip}-${p.port}-${p.protocol}`} port={p} />
                ))}
              </Section>
              <Section title={t("history.changes.changedServices")} tone="changed" count={d.changedServices.length}>
                {d.changedServices.map((c) => (
                  <Row key={`${c.ip}-${c.port}-${c.protocol}`}>
                    <span className="font-mono text-xs">
                      {c.ip}:{c.port}/{c.protocol}
                    </span>
                    <span className="text-muted-foreground">{serviceLabelText(c.before) ?? "—"}</span>
                    <ArrowRight className="size-3.5 text-muted-foreground" />
                    <span>{serviceLabelText(c.after) ?? "—"}</span>
                  </Row>
                ))}
              </Section>
              <Section title={t("history.changes.newFindings")} tone="added" count={d.newFindings.length}>
                {d.newFindings.map((f) => (
                  <FindingRow key={f.id ?? f.ruleId} finding={f} rules={rules.data} />
                ))}
              </Section>
              <Section title={t("history.changes.resolvedFindings")} tone="removed" count={d.resolvedFindings.length}>
                {d.resolvedFindings.map((f) => (
                  <FindingRow key={f.id ?? f.ruleId} finding={f} rules={rules.data} />
                ))}
              </Section>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function isEmptyDiff(d: ScanDiff): boolean {
  return [
    d.addedHosts,
    d.missingHosts,
    d.movedHosts,
    d.openedPorts,
    d.closedPorts,
    d.changedServices,
    d.newFindings,
    d.resolvedFindings,
  ].every((list) => list.length === 0);
}

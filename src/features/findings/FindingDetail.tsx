import { Check, EyeOff, RotateCcw } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { ExternalLink } from "@/components/ExternalLink";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { CveRecord, Evidence, Finding, FindingStatus, SecurityRule, TrustProblem } from "@/lib/bindings";
import { NVD_CVE_URL, localized, relevantForServer, useCveDetails, useSetFindingStatus } from "@/lib/security";

/** CVEs shown in the detail; the rest are linked on NVD. */
const MAX_CVES = 50;

const TRUST_PROBLEMS: readonly TrustProblem[] = [
  "unknownIssuer",
  "expired",
  "notYetValid",
  "nameMismatch",
  "revoked",
  "other",
];

function EvidenceValue({ evidence }: { evidence: Evidence }) {
  const { t } = useTranslation();
  if (evidence.key === "trustProblem" && TRUST_PROBLEMS.includes(evidence.value as TrustProblem)) {
    return <>{t(`scan.trustProblem.${evidence.value as TrustProblem}`)}</>;
  }
  if (evidence.key === "tls" && evidence.value === "none") {
    return <>{t("findings.tlsNone")}</>;
  }
  return <span className="font-mono">{evidence.value}</span>;
}

function CveItem({ cve }: { cve: CveRecord }) {
  const { t } = useTranslation();
  const local = cve.attackVector === "local" || cve.attackVector === "physical";
  const needsLogin = cve.privilegesRequired === "low" || cve.privilegesRequired === "high";
  return (
    <li className="rounded-md border p-2 text-xs" data-testid={`cve-${cve.id}`}>
      <div className="flex flex-wrap items-center gap-2">
        <ExternalLink href={`${NVD_CVE_URL}${cve.id}`}>
          <span className="font-mono font-medium">{cve.id}</span>
        </ExternalLink>
        {cve.severity && <SeverityBadge severity={cve.severity} />}
        {cve.cvssScore != null && (
          <span className="font-mono">
            {t("findings.detail.cvss")} {cve.cvssScore.toFixed(1)}{" "}
            <span className="text-muted-foreground">(v{cve.cvssVersion ?? "?"})</span>
          </span>
        )}
        {cve.component && cve.component !== "unknown" && (
          <Badge variant="outline" className="font-normal">
            {t(`findings.detail.component.${cve.component}`)}
          </Badge>
        )}
        {local && <Badge variant="secondary">{t("findings.detail.local")}</Badge>}
        {needsLogin && <Badge variant="secondary">{t("findings.detail.requiresAuth")}</Badge>}
        {cve.disputed && <Badge variant="secondary">{t("findings.detail.disputed")}</Badge>}
        {cve.distributionOnly && <Badge variant="secondary">{t("findings.detail.distributionOnly")}</Badge>}
        {cve.environment && cve.environment !== "any" && (
          <Badge variant="secondary">{t(`findings.detail.environment.${cve.environment}`)}</Badge>
        )}
        {cve.conditional && (
          <Badge variant="secondary" title={t("findings.detail.conditionalHint")}>
            {t("findings.detail.conditional")}
          </Badge>
        )}
        {cve.kev && (
          <Badge className="bg-red-600 text-white" title={t("findings.detail.kevHint")}>
            {t("findings.detail.kev")}
          </Badge>
        )}
        {cve.ransomware && <Badge variant="destructive">{t("findings.detail.ransomware")}</Badge>}
        {cve.published && (
          <span className="ml-auto text-muted-foreground">
            {t("findings.detail.published")}: {cve.published}
          </span>
        )}
      </div>
      {/* KEV items always show the full description: the conditions matter. */}
      <p className={cve.kev ? "mt-1 text-muted-foreground" : "mt-1 line-clamp-3 text-muted-foreground"} title={cve.description}>
        {cve.description}
      </p>
      {cve.kev && <p className="mt-1 font-medium text-amber-700 dark:text-amber-400">{t("findings.detail.kevCaveat")}</p>}
    </li>
  );
}

function CveGroup({ title, cves, testId }: { title: string; cves: CveRecord[]; testId: string }) {
  if (cves.length === 0) return null;
  return (
    <details className="rounded-md border p-2" data-testid={testId}>
      <summary className="cursor-pointer text-xs font-medium">{title}</summary>
      <ul className="mt-2 space-y-2">
        {cves.map((cve) => (
          <CveItem key={cve.id} cve={cve} />
        ))}
      </ul>
    </details>
  );
}

function CveList({ ids }: { ids: string[] }) {
  const { t } = useTranslation();
  const shown = ids.slice(0, MAX_CVES);
  const cves = useCveDetails(shown);
  const all = cves.data ?? [];
  const relevant = all.filter(relevantForServer);
  const clientOnly = all.filter((c) => c.component === "client");
  const questionable = all.filter((c) => c.component !== "client" && (c.disputed || c.distributionOnly));
  return (
    <div className="space-y-2">
      <p className="font-medium">{t("findings.detail.cves", { count: relevant.length, total: ids.length })}</p>
      <p className="text-xs text-muted-foreground">{t("findings.detail.cveHint")}</p>
      {cves.isPending && <p className="text-xs text-muted-foreground">{t("findings.detail.loadingCves")}</p>}
      {cves.error && <ErrorAlert error={cves.error} />}
      {cves.data && relevant.length === 0 && (
        <p className="text-xs text-muted-foreground">{t("findings.detail.relevantNone")}</p>
      )}
      <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
        <ul className="space-y-2" data-testid="cves-relevant">
          {relevant.map((cve) => (
            <CveItem key={cve.id} cve={cve} />
          ))}
        </ul>
        <CveGroup
          testId="cves-client"
          title={t("findings.detail.clientOnly", { count: clientOnly.length })}
          cves={clientOnly}
        />
        <CveGroup
          testId="cves-questionable"
          title={t("findings.detail.questionable", { count: questionable.length })}
          cves={questionable}
        />
      </div>
      {ids.length > MAX_CVES && (
        <p className="text-xs text-muted-foreground">{t("findings.detail.more", { count: ids.length - MAX_CVES })}</p>
      )}
    </div>
  );
}

function Notes({ finding }: { finding: Finding }) {
  const { t, i18n } = useTranslation();
  const notes = finding.notes ?? [];
  if (notes.length === 0) return null;
  return (
    <div data-testid="finding-notes">
      <p className="mb-1 font-medium">{t("findings.detail.notes")}</p>
      <ul className="list-disc space-y-1 pl-5 text-xs">
        {notes.map((n, i) => (
          <li key={i}>{localized(n, i18n.language)}</li>
        ))}
      </ul>
    </div>
  );
}

function StatusButtons({ finding }: { finding: Finding }) {
  const { t } = useTranslation();
  const setStatus = useSetFindingStatus();
  const id = finding.id;
  if (id == null) return null;
  const change = (status: FindingStatus) => setStatus.mutate({ id, status });
  return (
    <div className="flex flex-wrap items-center gap-2">
      {finding.status !== "confirmed" && finding.status !== "resolved" && (
        <Button size="sm" variant="outline" disabled={setStatus.isPending} onClick={() => change("confirmed")}>
          <Check /> {t("findings.detail.confirm")}
        </Button>
      )}
      {finding.status !== "ignored" && finding.status !== "resolved" && (
        <Button size="sm" variant="outline" disabled={setStatus.isPending} onClick={() => change("ignored")}>
          <EyeOff /> {t("findings.detail.ignore")}
        </Button>
      )}
      {(finding.status === "ignored" || finding.status === "confirmed") && (
        <Button size="sm" variant="ghost" disabled={setStatus.isPending} onClick={() => change("new")}>
          <RotateCcw /> {t("findings.detail.reopen")}
        </Button>
      )}
      {setStatus.error && <ErrorAlert error={setStatus.error} />}
    </div>
  );
}

function formatDate(ms: number | null, locale: string) {
  return ms == null ? "—" : new Date(ms).toLocaleString(locale);
}

export function FindingDetail({ finding, rule }: { finding: Finding; rule: SecurityRule | undefined }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  return (
    <div className="grid gap-4 p-3 text-sm lg:grid-cols-2" data-testid={`finding-detail-${finding.id ?? finding.ruleId}`}>
      <div className="space-y-3">
        {rule && <p>{localized(rule.description, lang)}</p>}
        <div>
          <p className="mb-1 font-medium">{t("findings.detail.evidence")}</p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
            {finding.evidence.map((e, i) => (
              <div key={`${e.key}-${i}`} className="contents">
                <dt className="text-muted-foreground">{t(`findings.evidence.${e.key}`)}</dt>
                <dd className="break-all">
                  <EvidenceValue evidence={e} />
                </dd>
              </div>
            ))}
          </dl>
        </div>
        <Notes finding={finding} />
        <p className="text-xs text-muted-foreground">{t(`findings.detail.confidenceHint.${finding.confidence}`)}</p>
        {rule && (
          <div className="rounded-md border-l-4 border-primary bg-muted/40 p-3">
            <p className="mb-1 font-medium">{t("findings.detail.remediation")}</p>
            <p>{localized(rule.remediation, lang)}</p>
          </div>
        )}
        {rule && rule.references.length > 0 && (
          <div>
            <p className="mb-1 font-medium">{t("findings.detail.references")}</p>
            <ul className="space-y-0.5 text-xs">
              {rule.references.map((url) => (
                <li key={url}>
                  <ExternalLink href={url} />
                </li>
              ))}
            </ul>
          </div>
        )}
        <StatusButtons finding={finding} />
        <p className="text-xs text-muted-foreground">
          {t("findings.detail.firstSeen")}: {formatDate(finding.firstSeenMs, lang)} · {t("findings.detail.lastSeen")}:{" "}
          {formatDate(finding.lastSeenMs, lang)}
        </p>
      </div>
      {finding.cveIds.length > 0 && <CveList ids={finding.cveIds} />}
    </div>
  );
}

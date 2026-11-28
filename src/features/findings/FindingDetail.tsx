import { Check, EyeOff, RotateCcw } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { ExternalLink } from "@/components/ExternalLink";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import type { Evidence, Finding, FindingStatus, SecurityRule, TrustProblem } from "@/lib/bindings";
import { NVD_CVE_URL, localized, useCveDetails, useSetFindingStatus } from "@/lib/security";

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

function CveList({ ids }: { ids: string[] }) {
  const { t } = useTranslation();
  const shown = ids.slice(0, MAX_CVES);
  const cves = useCveDetails(shown);
  return (
    <div className="space-y-2">
      <p className="font-medium">{t("findings.detail.cves", { count: ids.length })}</p>
      <p className="text-xs text-muted-foreground">{t("findings.detail.cveHint")}</p>
      {cves.isPending && <p className="text-xs text-muted-foreground">{t("findings.detail.loadingCves")}</p>}
      {cves.error && <ErrorAlert error={cves.error} />}
      <ul className="max-h-80 space-y-2 overflow-y-auto pr-1">
        {cves.data?.map((cve) => (
          <li key={cve.id} className="rounded-md border p-2 text-xs" data-testid={`cve-${cve.id}`}>
            <div className="flex flex-wrap items-center gap-2">
              <ExternalLink href={`${NVD_CVE_URL}${cve.id}`}>
                <span className="font-mono font-medium">{cve.id}</span>
              </ExternalLink>
              {cve.severity && <SeverityBadge severity={cve.severity} />}
              {cve.cvssScore != null && (
                <span className="font-mono">
                  {t("findings.detail.cvss")} {cve.cvssScore.toFixed(1)}
                  {cve.cvssVersion && <span className="text-muted-foreground"> (v{cve.cvssVersion})</span>}
                </span>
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
            <p className="mt-1 line-clamp-3 text-muted-foreground" title={cve.description}>
              {cve.description}
            </p>
          </li>
        ))}
      </ul>
      {ids.length > MAX_CVES && (
        <p className="text-xs text-muted-foreground">{t("findings.detail.more", { count: ids.length - MAX_CVES })}</p>
      )}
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

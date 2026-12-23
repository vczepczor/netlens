import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import type { PortService, SshInfo, StartTlsInfo, TlsInfo, UdpInfo } from "@/lib/bindings";
import { isUdpFactKey } from "@/lib/portscan";

function formatDate(ms: number | null, locale: string) {
  return ms == null ? "—" : new Date(ms).toLocaleDateString(locale);
}

/** Small TLS status badges for the table row. */
export function TlsBadges({ tls }: { tls: TlsInfo | null }) {
  const { t } = useTranslation();
  if (!tls) return <span className="text-muted-foreground">—</span>;
  const cert = tls.certificate;
  return (
    <div className="flex flex-wrap gap-1">
      <Badge variant="outline">{tls.version}</Badge>
      {cert?.expired && <Badge variant="destructive">{t("scan.tls.expired")}</Badge>}
      {(tls.legacyVersions ?? []).length > 0 && (
        <Badge variant="destructive">{t("scan.tls.legacy", { versions: (tls.legacyVersions ?? []).join(", ") })}</Badge>
      )}
      {(tls.weakCiphers ?? []).length > 0 && <Badge variant="destructive">{t("scan.tls.weakCiphers")}</Badge>}
      {cert?.selfSigned && <Badge variant="secondary">{t("scan.tls.selfSigned")}</Badge>}
      {tls.trustProblem && !cert?.selfSigned && <Badge variant="secondary">{t("scan.tls.untrusted")}</Badge>}
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="break-all">{children}</dd>
    </>
  );
}

function TlsDetail({ tls }: { tls: TlsInfo }) {
  const { t, i18n } = useTranslation();
  const cert = tls.certificate;
  return (
    <div className="space-y-2">
      <p className="flex items-center gap-2 font-medium">
        {tls.trustProblem ? (
          <ShieldAlert className="size-4 text-warning" />
        ) : (
          <ShieldCheck className="size-4 text-success" />
        )}
        {t("scan.detail.tls")}
      </p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        <Row label={t("scan.detail.version")}>{tls.version}</Row>
        <Row label={t("scan.detail.cipher")}>
          <span className="font-mono">{tls.cipherSuite}</span>
        </Row>
        {(tls.legacyVersions ?? []).length > 0 && (
          <Row label={t("scan.detail.legacyVersions")}>{(tls.legacyVersions ?? []).join(", ")}</Row>
        )}
        {(tls.weakCiphers ?? []).length > 0 && (
          <Row label={t("scan.detail.weakCiphers")}>
            <span className="font-mono">{(tls.weakCiphers ?? []).join(", ")}</span>
          </Row>
        )}
        <Row label={t("scan.detail.trust")}>
          {tls.trustProblem ? t(`scan.trustProblem.${tls.trustProblem}`) : t("scan.tls.trusted")}
        </Row>
        {cert && (
          <>
            <Row label={t("scan.detail.subject")}>{cert.subject || cert.commonName || "—"}</Row>
            <Row label={t("scan.detail.issuer")}>{cert.issuer}</Row>
            <Row label={t("scan.detail.san")}>{cert.subjectAltNames.join(", ") || "—"}</Row>
            <Row label={t("scan.detail.validity")}>
              {formatDate(cert.notBeforeMs, i18n.language)} – {formatDate(cert.notAfterMs, i18n.language)} (
              {cert.expired ? t("scan.tls.expired") : t("scan.tls.expiresIn", { days: cert.daysLeft })})
            </Row>
            <Row label={t("scan.detail.key")}>{cert.publicKey}</Row>
            <Row label={t("scan.detail.signature")}>{cert.signatureAlgorithm}</Row>
            <Row label={t("scan.detail.fingerprint")}>
              <span className="font-mono">{cert.sha256Fingerprint}</span>
            </Row>
          </>
        )}
      </dl>
    </div>
  );
}

function SshDetail({ ssh }: { ssh: SshInfo }) {
  const { t } = useTranslation();
  const k = ssh.kexInit;
  const join = (a: string[], b: string[]) => [...new Set([...a, ...b])].join(", ") || "—";
  return (
    <div className="space-y-2" data-testid="ssh-detail">
      <p className="font-medium">{t("scan.detail.ssh")}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        <Row label={t("scan.detail.sshIdent")}>
          <span className="font-mono">{ssh.ident.raw}</span>
        </Row>
        {k ? (
          <>
            <Row label={t("scan.detail.sshKex")}>
              <span className="font-mono">{k.kex.join(", ") || "—"}</span>
            </Row>
            <Row label={t("scan.detail.sshHostKey")}>
              <span className="font-mono">{k.hostKey.join(", ") || "—"}</span>
            </Row>
            <Row label={t("scan.detail.sshCiphers")}>
              <span className="font-mono">{join(k.cipherC2s, k.cipherS2c)}</span>
            </Row>
            <Row label={t("scan.detail.sshMacs")}>
              <span className="font-mono">{join(k.macC2s, k.macS2c)}</span>
            </Row>
            <Row label={t("scan.detail.sshCompression")}>
              <span className="font-mono">{join(k.compressionC2s, k.compressionS2c)}</span>
            </Row>
          </>
        ) : (
          <Row label={t("scan.detail.sshKex")}>{t("scan.detail.sshNoKex")}</Row>
        )}
      </dl>
    </div>
  );
}

function UdpDetail({ udp }: { udp: UdpInfo }) {
  const { t } = useTranslation();
  const facts = udp.facts ?? [];
  if (facts.length === 0) return null;
  const value = (v: string) => (v === "yes" || v === "no" ? t(`scan.udpValue.${v}`) : v);
  return (
    <div className="space-y-2" data-testid="udp-detail">
      <p className="font-medium">{t("scan.detail.udp")}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        {facts.map((f, i) => (
          <Row key={`${f.key}-${i}`} label={isUdpFactKey(f.key) ? t(`scan.udpFact.${f.key}`) : f.key}>
            {value(f.value)}
          </Row>
        ))}
      </dl>
    </div>
  );
}

function StartTlsDetail({ info }: { info: StartTlsInfo }) {
  const { t } = useTranslation();
  return (
    <div data-testid="starttls-detail">
      <p className="mb-1 font-medium">{t("scan.detail.starttls.title")}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
        <Row label={info.protocol === "ftp" ? "AUTH TLS" : t("scan.detail.starttls.offered")}>
          {t(info.offered ? "scan.detail.starttls.yes" : "scan.detail.starttls.no")}
        </Row>
        {info.plainLogin != null && (
          <Row label={t("scan.detail.starttls.plainLogin")}>
            <span className={info.plainLogin ? "font-medium text-destructive" : undefined}>
              {t(info.plainLogin ? "scan.detail.starttls.plainYes" : "scan.detail.starttls.plainNo")}
            </span>
          </Row>
        )}
      </dl>
    </div>
  );
}

/** Expanded detail of one open port. */
export function ServiceDetail({ service }: { service: PortService }) {
  const { t } = useTranslation();
  return (
    <div className="grid gap-4 p-3 text-sm lg:grid-cols-2" data-testid={`service-${service.ip}-${service.port}-${service.protocol}`}>
      <div className="space-y-3">
        {service.banner && (
          <div>
            <p className="mb-1 font-medium">{t("scan.detail.banner")}</p>
            <pre className="max-h-32 overflow-auto rounded-md bg-muted p-2 font-mono text-xs whitespace-pre-wrap">
              {service.banner}
            </pre>
          </div>
        )}
        {service.http && (
          <div>
            <p className="mb-1 font-medium">{t("scan.detail.http")}</p>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
              <Row label={t("scan.detail.httpStatus")}>{service.http.status}</Row>
              <Row label={t("scan.detail.httpServer")}>{service.http.server ?? "—"}</Row>
              <Row label={t("scan.detail.httpTitle")}>{service.http.title ?? "—"}</Row>
            </dl>
          </div>
        )}
        {service.starttls && <StartTlsDetail info={service.starttls} />}
        {service.ftp && (
          <p className={service.ftp.anonymous ? "font-medium text-destructive" : "text-muted-foreground"}>
            {t("scan.detail.ftpAnonymous")}:{" "}
            {t(service.ftp.anonymous ? "scan.detail.ftpAnonymousYes" : "scan.detail.ftpAnonymousNo")}
          </p>
        )}
        {service.smb && (
          <p className={service.smb.smb1 ? "font-medium text-destructive" : "text-muted-foreground"}>
            {service.smb.smb1 ? t("scan.detail.smb1Enabled") : t("scan.detail.smb1Disabled")}
          </p>
        )}
        <p className="text-xs text-muted-foreground">
          {t(`scan.confidenceHint.${service.service.confidence}`)}
          {service.service.rule && ` · ${t("scan.detail.rule")}: ${service.service.rule}`}
        </p>
      </div>
      {service.tls && <TlsDetail tls={service.tls} />}
      {service.ssh && <SshDetail ssh={service.ssh} />}
      {service.udp && <UdpDetail udp={service.udp} />}
    </div>
  );
}

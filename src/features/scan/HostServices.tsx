import { Fragment, useState } from "react";
import { ChevronRight } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ServiceDetail, TlsBadges } from "@/features/scan/ServiceDetail";
import type { PortService } from "@/lib/bindings";
import { productText, serviceKey } from "@/lib/portscan";
import { cn } from "@/lib/utils";

const CONFIDENCE_VARIANT = { low: "outline", medium: "secondary", high: "default" } as const;

/** Open ports of one host. */
export function HostServices({ ip, name, services }: { ip: string; name?: string | null; services: PortService[] }) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState<string | null>(null);

  return (
    <Card data-testid={`host-${ip}`}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <span className="font-mono">{ip}</span>
          {name && <span className="font-normal text-muted-foreground">{name}</span>}
          <Badge variant="outline">{t("scan.count", { count: services.length })}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-24">{t("scan.columns.port")}</TableHead>
              <TableHead>{t("scan.columns.service")}</TableHead>
              <TableHead>{t("scan.columns.product")}</TableHead>
              <TableHead>{t("scan.columns.confidence")}</TableHead>
              <TableHead>{t("scan.columns.security")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {services.map((s) => {
              const key = serviceKey(s);
              return (
                <Fragment key={key}>
                  <TableRow
                    className="cursor-pointer"
                    aria-expanded={expanded === key}
                    onClick={() => setExpanded((cur) => (cur === key ? null : key))}
                  >
                    <TableCell className="font-mono">
                      <span className="flex items-center gap-1">
                        <ChevronRight
                          className={cn("size-3.5 text-muted-foreground transition-transform", expanded === key && "rotate-90")}
                        />
                        {s.port}/{s.protocol}
                      </span>
                    </TableCell>
                    <TableCell>{s.service.name ?? <span className="text-muted-foreground">?</span>}</TableCell>
                    <TableCell>
                      <span className="block max-w-64 truncate" title={productText(s)}>
                        {productText(s) || <span className="text-muted-foreground">—</span>}
                      </span>
                    </TableCell>
                    <TableCell>
                      <Badge variant={CONFIDENCE_VARIANT[s.service.confidence]} title={t(`scan.confidenceHint.${s.service.confidence}`)}>
                        {t(`scan.confidence.${s.service.confidence}`)}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <TlsBadges tls={s.tls} />
                    </TableCell>
                  </TableRow>
                  {expanded === key && (
                    <TableRow className="bg-muted/30 hover:bg-muted/30">
                      <TableCell colSpan={5} className="whitespace-normal">
                        <ServiceDetail service={s} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

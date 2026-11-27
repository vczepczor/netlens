import { useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";
import { Loader2, Search } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { NativeSelect } from "@/components/NativeSelect";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { commands, type DnsQuery, type DnsRecordType } from "@/lib/bindings";
import { formatMs } from "@/lib/diag";

const RECORD_TYPES: DnsRecordType[] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR"];

export function DnsTab() {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [recordType, setRecordType] = useState<DnsRecordType>("A");
  const [server, setServer] = useState("");
  const lookup = useMutation({ mutationFn: (query: DnsQuery) => commands.dnsLookup(query) });
  const answer = lookup.data;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    lookup.mutate({ name, recordType, server: server.trim() || null });
  };

  return (
    <div className="space-y-4">
      <form onSubmit={submit} className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end">
        <div className="space-y-1.5">
          <Label htmlFor="dns-name">{t("diagnostics.dns.name")}</Label>
          <Input
            id="dns-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("diagnostics.dns.namePlaceholder")}
            required
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="dns-type">{t("diagnostics.dns.type")}</Label>
          <NativeSelect id="dns-type" className="w-28" value={recordType} onChange={(e) => setRecordType(e.target.value as DnsRecordType)}>
            {RECORD_TYPES.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </NativeSelect>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="dns-server">{t("diagnostics.dns.server")}</Label>
          <Input
            id="dns-server"
            className="w-40"
            value={server}
            onChange={(e) => setServer(e.target.value)}
            placeholder={t("diagnostics.dns.serverPlaceholder")}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <Button type="submit" disabled={lookup.isPending}>
          {lookup.isPending ? <Loader2 className="animate-spin" /> : <Search />}
          {t("diagnostics.dns.lookup")}
        </Button>
      </form>
      <p className="text-xs text-muted-foreground">{t("diagnostics.dns.ipHint")}</p>

      {lookup.isError && <ErrorAlert error={lookup.error} />}

      {answer && !lookup.isPending && (
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              {t("diagnostics.dns.result", {
                name: answer.queryName,
                type: answer.recordType,
                servers: answer.servers.join(", "),
                ms: formatMs(answer.durationMs),
              })}
              <Badge variant={answer.status === "ok" ? "secondary" : "outline"}>
                {t(`diagnostics.dns.status.${answer.status}`)}
              </Badge>
            </CardTitle>
          </CardHeader>
          {answer.records.length > 0 && (
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("diagnostics.dns.colName")}</TableHead>
                    <TableHead>{t("diagnostics.dns.colType")}</TableHead>
                    <TableHead className="text-right">{t("diagnostics.dns.colTtl")}</TableHead>
                    <TableHead>{t("diagnostics.dns.colValue")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {answer.records.map((r, i) => (
                    <TableRow key={`${i}-${r.value}`}>
                      <TableCell className="font-mono text-xs">{r.name}</TableCell>
                      <TableCell>{r.recordType}</TableCell>
                      <TableCell className="text-right font-mono text-xs">{r.ttl}</TableCell>
                      <TableCell className="font-mono text-xs break-all whitespace-normal">{r.value}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          )}
        </Card>
      )}
    </div>
  );
}

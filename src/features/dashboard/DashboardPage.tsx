import { Cpu } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useAppInfo } from "@/lib/queries";

export function DashboardPage() {
  const { t } = useTranslation();
  const { data, isPending, isError } = useAppInfo();

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("dashboard.title")}</h1>
        <p className="text-muted-foreground">{t("dashboard.welcome")}</p>
      </header>

      <Card className="max-w-md">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Cpu className="size-4 text-muted-foreground" />
            {t("dashboard.engineCard")}
          </CardTitle>
        </CardHeader>
        <CardContent>
          {isPending && <p className="text-sm text-muted-foreground">{t("dashboard.loading")}</p>}
          {isError && <p className="text-sm text-destructive">{t("dashboard.loadError")}</p>}
          {data && (
            <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
              <dt className="text-muted-foreground">{t("dashboard.version")}</dt>
              <dd data-testid="app-version">{data.version}</dd>
              <dt className="text-muted-foreground">{t("dashboard.os")}</dt>
              <dd>{data.os}</dd>
              <dt className="text-muted-foreground">{t("dashboard.mode")}</dt>
              <dd>{t(`privilegeMode.${data.privilegeMode}`)}</dd>
            </dl>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

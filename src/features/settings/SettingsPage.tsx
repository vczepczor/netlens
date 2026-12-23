import { useTranslation } from "react-i18next";

import { LanguageSwitcher } from "@/components/LanguageSwitcher";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { BackgroundSettings } from "@/features/settings/BackgroundSettings";
import { CveSettings } from "@/features/settings/CveSettings";
import { ExtendedModeSettings } from "@/features/settings/ExtendedModeSettings";
import { InvasiveChecksSettings } from "@/features/settings/InvasiveChecksSettings";
import { NotificationSettings } from "@/features/settings/NotificationSettings";
import { UpdateSettings } from "@/features/settings/UpdateSettings";

export function SettingsPage() {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">{t("settings.title")}</h1>
      <Card className="max-w-xl">
        <CardHeader>
          <CardTitle>{t("settings.language")}</CardTitle>
          <CardDescription>{t("settings.languageHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          <LanguageSwitcher />
        </CardContent>
      </Card>
      <Card className="max-w-xl">
        <CardHeader>
          <CardTitle>{t("settings.appearance")}</CardTitle>
          <CardDescription>{t("settings.appearanceHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          <ThemeSwitcher />
        </CardContent>
      </Card>
      <NotificationSettings />
      <BackgroundSettings />
      <CveSettings />
      <InvasiveChecksSettings />
      <ExtendedModeSettings />
      <UpdateSettings />
    </div>
  );
}

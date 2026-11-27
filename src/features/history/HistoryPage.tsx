import { useTranslation } from "react-i18next";

import { ComingSoon } from "@/components/ComingSoon";

export function HistoryPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("nav.history")} description={t("pages.history")} milestone="M5" />;
}

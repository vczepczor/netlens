import { useTranslation } from "react-i18next";

import { ComingSoon } from "@/components/ComingSoon";

export function DiagnosticsPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("nav.diagnostics")} description={t("pages.diagnostics")} milestone="M1" />;
}

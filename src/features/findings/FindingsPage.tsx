import { useTranslation } from "react-i18next";

import { ComingSoon } from "@/components/ComingSoon";

export function FindingsPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("nav.findings")} description={t("pages.findings")} milestone="M4" />;
}

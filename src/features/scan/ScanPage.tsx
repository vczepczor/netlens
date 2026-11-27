import { useTranslation } from "react-i18next";

import { ComingSoon } from "@/components/ComingSoon";

export function ScanPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("nav.scan")} description={t("pages.scan")} milestone="M3" />;
}

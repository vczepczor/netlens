import { useTranslation } from "react-i18next";

import { useUiStore } from "@/app/ui-store";
import { Button } from "@/components/ui/button";
import { SUPPORTED_LANGUAGES } from "@/i18n";

/** Segmented CS/EN toggle. Persists the choice via the settings store. */
export function LanguageSwitcher() {
  const { t } = useTranslation();
  const language = useUiStore((s) => s.language);
  const setLanguage = useUiStore((s) => s.setLanguage);

  return (
    <div role="group" aria-label={t("header.language")} className="flex gap-1">
      {SUPPORTED_LANGUAGES.map((lang) => (
        <Button
          key={lang}
          size="sm"
          variant={lang === language ? "secondary" : "ghost"}
          aria-pressed={lang === language}
          title={t(`languages.${lang}`)}
          onClick={() => void setLanguage(lang)}
        >
          {lang.toUpperCase()}
        </Button>
      ))}
    </div>
  );
}

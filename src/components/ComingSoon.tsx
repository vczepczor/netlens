import type { ReactNode } from "react";
import { Construction } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

interface ComingSoonProps {
  title: ReactNode;
  description: ReactNode;
  /** Roadmap milestone that delivers this screen, e.g. "M2". */
  milestone: string;
}

/** Placeholder for screens that arrive in later milestones. */
export function ComingSoon({ title, description, milestone }: ComingSoonProps) {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        <p className="text-muted-foreground">{description}</p>
      </header>
      <Card className="max-w-xl">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Construction className="size-4 text-muted-foreground" />
            {t("comingSoon.title")}
            <Badge variant="outline">{milestone}</Badge>
          </CardTitle>
          <CardDescription>{t("comingSoon.description", { milestone })}</CardDescription>
        </CardHeader>
        <CardContent />
      </Card>
    </div>
  );
}

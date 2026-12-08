import { useEffect, useState } from "react";
import type { TFunction } from "i18next";
import { Filter, Loader2, X } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { commands, type FilterError } from "@/lib/bindings";
import { useCaptureStore } from "@/lib/capture";
import { cn } from "@/lib/utils";

const FILTER_EXAMPLES = ["dns", "tcp.port == 443", "ip.addr == 192.168.1.1", "http or tls", "not arp"];

type Validity = "empty" | "pending" | "valid" | "invalid";

/** Translated description of a display filter error. */
function filterErrorText(error: FilterError, t: TFunction): string {
  return t(`capture.filter.errors.${error.kind}`, { position: error.position + 1, token: error.token });
}

/** Display filter: validated while typing, applied with Enter. */
export function DisplayFilterBar() {
  const { t } = useTranslation();
  const filter = useCaptureStore((s) => s.filter);
  const total = useCaptureStore((s) => s.rows.length);
  const applyFilter = useCaptureStore((s) => s.applyFilter);
  const [text, setText] = useState(filter.text);
  // Result of the last syntax check, for the text it was made for.
  const [checked, setChecked] = useState<{ text: string; error: FilterError | null }>({
    text: filter.text,
    error: null,
  });
  const trimmed = text.trim();
  const validity: Validity = !trimmed
    ? "empty"
    : checked.text !== trimmed
      ? "pending"
      : checked.error
        ? "invalid"
        : "valid";

  // Check the syntax shortly after typing stops.
  useEffect(() => {
    if (!trimmed) return;
    let current = true;
    const timer = setTimeout(() => {
      commands
        .checkCaptureFilter(trimmed)
        .then((error) => {
          if (current) setChecked({ text: trimmed, error });
        })
        .catch(() => {});
    }, 150);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [trimmed]);

  async function apply(value = text) {
    const error = await applyFilter(value);
    setChecked({ text: value.trim(), error });
  }

  function reset() {
    setText("");
    void apply("");
  }

  const pendingChange = trimmed !== filter.text;
  const shown = filter.indices?.length ?? total;

  return (
    <div className="space-y-1">
      <form
        className="flex items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void apply();
        }}
      >
        <div className="relative flex-1">
          <Filter className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            aria-label={t("capture.filter.label")}
            aria-invalid={validity === "invalid"}
            className={cn(
              "h-8 pl-8 font-mono",
              validity === "valid" && "border-emerald-500 bg-emerald-50 dark:bg-emerald-950/30",
              validity === "invalid" && "border-red-500 bg-red-50 dark:bg-red-950/30",
            )}
            placeholder={t("capture.filter.placeholder")}
            value={text}
            onChange={(e) => setText(e.target.value)}
            spellCheck={false}
          />
        </div>
        <Button type="submit" size="sm" variant={pendingChange ? "default" : "outline"} disabled={validity === "invalid"}>
          {filter.running ? <Loader2 className="animate-spin" /> : null}
          {t("capture.filter.apply")}
        </Button>
        {(text || filter.text) && (
          <Button type="button" size="sm" variant="ghost" onClick={reset} aria-label={t("capture.filter.clear")}>
            <X />
          </Button>
        )}
        <span className="w-44 text-right text-xs text-muted-foreground tabular-nums" data-testid="capture-shown">
          {filter.text ? t("capture.filter.shown", { shown, total }) : t("capture.filter.all", { count: total })}
        </span>
      </form>
      {validity === "invalid" && checked.error ? (
        <p className="text-xs text-red-700 dark:text-red-400" role="alert">
          {filterErrorText(checked.error, t)}
        </p>
      ) : (
        <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          {t("capture.filter.examples")}
          {FILTER_EXAMPLES.map((example) => (
            <button
              key={example}
              type="button"
              className="rounded border px-1.5 font-mono hover:bg-accent"
              onClick={() => {
                setText(example);
                void apply(example);
              }}
            >
              {example}
            </button>
          ))}
        </p>
      )}
    </div>
  );
}

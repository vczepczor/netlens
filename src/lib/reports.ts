import { useMutation, useQuery } from "@tanstack/react-query";

import { commands, type CsvDataset, type ReportFormat, type ReportLanguage, type ReportOptions } from "@/lib/bindings";

export const CSV_DATASETS: CsvDataset[] = ["findings", "services", "devices"];

/** Completed or interrupted scans a report can be made of (newest first). */
export function useReportableScans() {
  return useQuery({
    queryKey: ["reportableScans"],
    queryFn: async () => {
      const scans = await commands.listScans(null, 100, null);
      // Router checks have no report template yet.
      return scans.filter((s) => s.scan.status !== "running" && s.scan.kind !== "upnp");
    },
  });
}

/** Report language from the UI language. */
export function reportLanguage(uiLanguage: string): ReportLanguage {
  return uiLanguage.startsWith("cs") ? "cs" : "en";
}

export type ExportRequest = { options: ReportOptions; format: ReportFormat; dataset: CsvDataset };

/**
 * Build the report and let the backend ask where to save it. Resolves to
 * `null` when the user cancels the save dialog.
 */
export function useExportReport() {
  return useMutation({
    mutationFn: ({ options, format, dataset }: ExportRequest) => commands.exportReport(options, format, dataset),
  });
}

/**
 * Show the report in a print window; the system print dialog offers
 * "Save as PDF". Nothing is saved by NetScope itself.
 */
export function usePrintReport() {
  return useMutation({
    mutationFn: (options: ReportOptions) => commands.printReport(options),
  });
}

/** Open the last saved report / show it in the file manager. */
export function useOpenLastReport() {
  return useMutation({
    mutationFn: (reveal: boolean) => (reveal ? commands.revealLastReport() : commands.openLastReport()),
  });
}

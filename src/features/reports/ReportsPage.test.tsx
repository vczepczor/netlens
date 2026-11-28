import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter, RouterProvider } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ReportsPage } from "@/features/reports/ReportsPage";
import i18n from "@/i18n";
import { commands, type ScanSummary } from "@/lib/bindings";

vi.mock("@/lib/bindings", () => ({
  commands: {
    listScans: vi.fn(),
    exportReport: vi.fn(),
    printReport: vi.fn().mockResolvedValue(null),
    openLastReport: vi.fn().mockResolvedValue(true),
    revealLastReport: vi.fn().mockResolvedValue(true),
  },
}));

const START = 1_700_000_000_000;

function summary(id: number, kind: string, status: ScanSummary["scan"]["status"], target: string): ScanSummary {
  return {
    scan: { id, kind, target, status, startedMs: START + id, finishedMs: START + id + 5000 },
    hostCount: 1,
    serviceCount: kind === "ports" ? 3 : 0,
    findingCount: kind === "ports" ? 2 : 0,
  };
}

// Newest first, as the backend returns them.
const SCANS = [
  summary(5, "ports", "cancelled", "192.168.1.9"),
  summary(4, "discovery", "completed", "192.168.1.0/24"),
  summary(3, "ports", "completed", "192.168.1.1"),
  summary(2, "ports", "running", "192.168.1.2"),
];

function renderPage(path = "/reports") {
  const router = createMemoryRouter([{ path: "/reports", Component: ReportsPage }], { initialEntries: [path] });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe("ReportsPage", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    vi.mocked(commands.listScans).mockResolvedValue(SCANS);
    await i18n.changeLanguage("cs");
  });

  it("exports the newest completed port scan as HTML and offers to open it", async () => {
    vi.mocked(commands.exportReport).mockResolvedValue({
      fileName: "netscope-192.168.1.1-2023-11-14.html",
      path: "C:\\Reports\\netscope-192.168.1.1-2023-11-14.html",
    });
    const user = userEvent.setup();
    renderPage();

    const select = await screen.findByLabelText("Sken");
    expect(select).toHaveValue("3");
    // Running scans cannot be reported on.
    expect(screen.queryByRole("option", { name: /č\. 2 ·/ })).not.toBeInTheDocument();
    expect(screen.getByLabelText("Zahrnout úvodní zprávy služeb (bannery)")).toBeInTheDocument();

    await user.click(screen.getByLabelText("Zkrátit MAC adresy"));
    await user.click(screen.getByRole("button", { name: "Uložit HTML" }));

    expect(commands.exportReport).toHaveBeenCalledWith(
      {
        scanId: 3,
        language: "cs",
        includeDiff: true,
        includeInactiveFindings: false,
        includeBanners: true,
        redactMac: true,
      },
      "html",
      "findings",
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Report uložen: netscope-192.168.1.1-2023-11-14.html");

    await user.click(screen.getByRole("button", { name: "Zobrazit ve složce" }));
    expect(commands.revealLastReport).toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Otevřít" }));
    expect(commands.openLastReport).toHaveBeenCalled();
  });

  it("preselects the scan from the URL; a device inventory exports only the devices table", async () => {
    vi.mocked(commands.exportReport).mockResolvedValue(null);
    const user = userEvent.setup();
    renderPage("/reports?scan=4");

    expect(await screen.findByLabelText("Sken")).toHaveValue("4");
    expect(screen.queryByLabelText("Zahrnout úvodní zprávy služeb (bannery)")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Tabulka v CSV")).toHaveValue("devices");

    await user.click(screen.getByRole("button", { name: "Uložit CSV" }));
    expect(commands.exportReport).toHaveBeenCalledWith(expect.objectContaining({ scanId: 4 }), "csv", "devices");
    // Cancelled save dialog: no confirmation.
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("creates a PDF through the print window with the chosen options", async () => {
    const user = userEvent.setup();
    renderPage();

    await user.click(await screen.findByLabelText("Zahrnout ignorované a vyřešené nálezy"));
    await user.click(screen.getByRole("button", { name: "Vytvořit PDF" }));

    expect(commands.printReport).toHaveBeenCalledWith(
      expect.objectContaining({ scanId: 3, language: "cs", includeInactiveFindings: true }),
    );
    expect(commands.exportReport).not.toHaveBeenCalled();
  });

  it("warns about incomplete scans and shows translated errors", async () => {
    vi.mocked(commands.exportReport).mockRejectedValue({ code: "report.write", message: "access denied" });
    const user = userEvent.setup();
    renderPage();

    await user.selectOptions(await screen.findByLabelText("Sken"), "5");
    expect(screen.getByText(/Tento sken nebyl dokončen/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Uložit JSON" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Report se nepodařilo uložit.");
  });
});

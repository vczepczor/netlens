import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { InvasiveChecksSettings } from "@/features/settings/InvasiveChecksSettings";
import i18n from "@/i18n";
import { commands } from "@/lib/bindings";

vi.mock("@/lib/bindings", () => ({
  commands: { invasiveChecks: vi.fn(), setInvasiveChecks: vi.fn() },
}));

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <InvasiveChecksSettings />
    </QueryClientProvider>,
  );
}

describe("InvasiveChecksSettings", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.invasiveChecks).mockReset().mockResolvedValue({ snmpPublic: false, ftpAnonymous: false });
    vi.mocked(commands.setInvasiveChecks).mockReset().mockImplementation(async (checks) => checks);
  });

  it("is off, marked as invasive and switched on only by the user", async () => {
    renderCard();
    const toggle = await screen.findByRole("checkbox", { name: /default SNMP password/ });
    await vi.waitFor(() => expect(toggle).toBeEnabled());
    expect(toggle).not.toBeChecked();
    expect(screen.getByText("Invasive")).toBeInTheDocument();
    expect(screen.getByText(/written to the audit log/)).toBeInTheDocument();
    expect(commands.setInvasiveChecks).not.toHaveBeenCalled();

    await userEvent.click(toggle);
    expect(commands.setInvasiveChecks).toHaveBeenCalledWith({ snmpPublic: true, ftpAnonymous: false });
    await vi.waitFor(() => expect(toggle).toBeChecked());
  });

  it("changes one check without touching the other", async () => {
    vi.mocked(commands.invasiveChecks).mockResolvedValue({ snmpPublic: true, ftpAnonymous: false });
    renderCard();
    const ftp = await screen.findByRole("checkbox", { name: /anonymous FTP/ });
    await vi.waitFor(() => expect(ftp).toBeEnabled());
    expect(ftp).not.toBeChecked();
    await userEvent.click(ftp);
    expect(commands.setInvasiveChecks).toHaveBeenLastCalledWith({ snmpPublic: true, ftpAnonymous: true });
    await vi.waitFor(() => expect(ftp).toBeChecked());

    await userEvent.click(screen.getByRole("checkbox", { name: /default SNMP password/ }));
    expect(commands.setInvasiveChecks).toHaveBeenLastCalledWith({ snmpPublic: false, ftpAnonymous: true });
  });

  it("stays off when the backend cannot save it", async () => {
    vi.mocked(commands.setInvasiveChecks).mockRejectedValue({ code: "store.database", message: "locked" });
    renderCard();
    const toggle = await screen.findByRole("checkbox", { name: /default SNMP password/ });
    await vi.waitFor(() => expect(toggle).toBeEnabled());
    await userEvent.click(toggle);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(toggle).not.toBeChecked();
  });
});

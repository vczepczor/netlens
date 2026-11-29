import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { commands } from "@/lib/bindings";

const APP_INFO_KEY = ["appInfo"] as const;
const PRIVILEGE_KEY = ["privilegeStatus"] as const;

/** Engine version, OS and privilege mode. Static until the privilege status is re-checked. */
export function useAppInfo() {
  return useQuery({
    queryKey: APP_INFO_KEY,
    queryFn: () => commands.getAppInfo(),
    staleTime: Infinity,
  });
}

/** Administrator rights and packet capture (extended mode), probed once and cached by the backend. */
export function usePrivilegeStatus() {
  return useQuery({
    queryKey: PRIVILEGE_KEY,
    queryFn: () => commands.getPrivilegeStatus(false),
    staleTime: Infinity,
  });
}

/** Probe the privilege status again (e.g. after installing Npcap) and update the header badge. */
export function useRecheckPrivileges() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => commands.getPrivilegeStatus(true),
    onSuccess: async (status) => {
      client.setQueryData(PRIVILEGE_KEY, status);
      await client.invalidateQueries({ queryKey: APP_INFO_KEY });
    },
  });
}

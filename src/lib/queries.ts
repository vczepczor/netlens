import { useQuery } from "@tanstack/react-query";

import { commands } from "@/lib/bindings";

/** Engine version, OS and privilege mode. Static for the app's lifetime. */
export function useAppInfo() {
  return useQuery({
    queryKey: ["appInfo"],
    queryFn: () => commands.getAppInfo(),
    staleTime: Infinity,
  });
}

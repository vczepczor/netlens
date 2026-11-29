import { Network } from "lucide-react";
import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { useTranslation } from "react-i18next";

import type { MapNodeData } from "@/features/map/model";
import { KIND_ICON, RISK_STYLE } from "@/features/map/style";
import { cn } from "@/lib/utils";

export type DeviceFlowNode = Node<MapNodeData, "device">;

// Handles sit in the middle so straight edges run centre to centre.
const HANDLE_CLASS = "top-1/2! left-1/2! size-px! min-w-0! min-h-0! border-0! bg-transparent! opacity-0!";

/** One device on the network map. */
export function DeviceNode({ data, selected }: NodeProps<DeviceFlowNode>) {
  const { t } = useTranslation();
  const Icon = data.ip === "" ? Network : KIND_ICON[data.kind];
  return (
    <div
      className={cn(
        "flex w-40 flex-col items-center gap-1 rounded-lg border-2 bg-card px-2 py-2 text-center shadow-sm",
        RISK_STYLE[data.risk],
        data.isSelf && "ring-2 ring-primary ring-offset-2",
        selected && "outline-2 outline-primary",
      )}
      data-testid={`map-node-${data.ip || "network"}`}
    >
      <Handle type="target" position={Position.Top} className={HANDLE_CLASS} isConnectable={false} />
      <Icon className="size-6 text-foreground/80" aria-hidden />
      <span className="w-full truncate text-xs font-medium" title={data.label}>
        {data.ip === "" ? t("map.network") : data.label}
      </span>
      {data.ip !== "" && <span className="font-mono text-[10px] text-muted-foreground">{data.ip}</span>}
      {(data.isSelf || data.isGateway) && (
        <span className="text-[10px] font-medium text-primary">
          {t(data.isSelf ? "map.thisComputer" : "map.gateway")}
        </span>
      )}
      <Handle type="source" position={Position.Bottom} className={HANDLE_CLASS} isConnectable={false} />
    </div>
  );
}

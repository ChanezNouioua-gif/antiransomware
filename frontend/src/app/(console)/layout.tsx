"use client";

import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { ConsoleData } from "@/components/ConsoleData";
import { Rail } from "@/components/Rail";
import { TopBar } from "@/components/TopBar";

export default function ConsoleLayout({ children }: { children: ReactNode }) {
  const path = usePathname();
  return (
    <ConsoleData>
      <div className="shell" data-pane={path === "/" ? "list" : "detail"}>
        <TopBar />
        <Rail />
        <main className="main" id="main">
          {children}
        </main>
      </div>
    </ConsoleData>
  );
}

"use client";

import * as React from "react";

import { formatCivil, formatHMS, serverNow } from "@/lib/global-clock";

/**
 * 全局时钟显示组件：走服务端统一时间线，每秒刷新。
 *
 * 先空着、挂载后才填时间：静态导出的首屏与服务端渲染不比对错，
 * 避免水合不一致（hydration mismatch）。
 *
 * variant：
 *   - "hms"   只显示 24 小时制时分秒，用于版本号旁
 *   - "civil" 公历带秒，用于「请求重发」页那种需要完整时刻的地方
 */
export function GlobalClock({
  variant = "hms",
  className,
  title,
}: {
  variant?: "hms" | "civil";
  className?: string;
  title?: string;
}) {
  const [now, setNow] = React.useState<Date | null>(null);

  React.useEffect(() => {
    const tick = () => setNow(serverNow());
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, []);

  if (!now) return null;

  return (
    <span className={className} title={title}>
      {variant === "civil" ? formatCivil(now) : formatHMS(now)}
    </span>
  );
}

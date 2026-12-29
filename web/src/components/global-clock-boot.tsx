"use client";

import * as React from "react";

import { startGlobalClock } from "@/lib/global-clock";

/**
 * 挂载即启动全局时钟校准（一次 + 每三小时自动一次）。
 *
 * 本身不渲染任何东西：它只负责让 serverNow() 在整个应用生命周期内保持对齐，
 * 各页面按需自己调 serverNow() / formatHMS() 展示时间。
 */
export function GlobalClockBoot() {
  React.useEffect(() => {
    return startGlobalClock();
  }, []);
  return null;
}

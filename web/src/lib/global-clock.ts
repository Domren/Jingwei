// 全局时钟：把浏览器时间对齐到服务端统一时间源（后端 clock 包）。
//
// 为什么需要：过去各页面各用 new Date()，浏览器时钟一偏，前端显示的时间就跟
// 服务端日志对不上，排查「这个任务到底几点跑的」要来回换算。这里在应用启动时
// 取一次服务端时间，算出本地与服务端的差值，之后所有需要「现在几点」的地方都
// 用 serverNow()——它走的是服务端那条时间线，与任务日志行首的时间同源。
//
// 校准时机与后端一致：启动时校准一次，之后每三小时自动重新校准一次。

const RECALIBRATE_MS = 3 * 60 * 60 * 1000;

/** 服务端 /api/health 返回的时间块。 */
export type ServerTimeInfo = {
  now: string;
  hms: string;
  civil: string;
  unix_ms: number;
  offset: string;
  calibrations: number;
  calibrated_at: string;
  last_drift: string;
  interval: string;
};

// offsetMs = 服务端时间 - 浏览器时间。正值表示浏览器慢了。
let offsetMs = 0;
let calibrated = false;
let calibratedAt = 0;
let calibrations = 0;
let lastDriftMs = 0;

/** 服务端统一时间线上的「现在」。未校准前退化为浏览器时间。 */
export function serverNow(): Date {
  return new Date(Date.now() + offsetMs);
}

/** 是否已经完成过至少一次校准。 */
export function isClockCalibrated(): boolean {
  return calibrated;
}

/** 当前偏移量（毫秒），正值表示浏览器慢于服务端。 */
export function clockOffsetMs(): number {
  return offsetMs;
}

/** 校准统计，供界面展示与排查。 */
export function clockStats(): { calibrated: boolean; offsetMs: number; calibrations: number; calibratedAt: number; lastDriftMs: number } {
  return { calibrated, offsetMs, calibrations, calibratedAt, lastDriftMs };
}

/**
 * 向服务端校准一次。失败时保持上一次的偏移量，不把界面时间打回浏览器时间——
 * 一次网络抖动不该让全局时间跳变。
 */
export async function calibrateClock(): Promise<boolean> {
  // 静态/Mock 导出（CI 视觉验证、离线预览）没有后端，/api/health 必然 404，
  // 直接请求会在每个页面留下一条 console 404 报错。直接跳过校准。
  if (process.env.NEXT_PUBLIC_MOCK === "1") return false;
  try {
    const t0 = Date.now();
    const res = await fetch("/api/health", { cache: "no-store" });
    if (!res.ok) return false;
    const t1 = Date.now();
    const body = (await res.json()) as { time?: ServerTimeInfo };
    const serverMs = body?.time?.unix_ms;
    if (typeof serverMs !== "number" || !Number.isFinite(serverMs)) return false;

    // 用请求往返的中点抵消网络延迟，避免把延迟算进偏移。
    const localMid = (t0 + t1) / 2;
    const next = Math.round(serverMs - localMid);

    if (calibrated) {
      lastDriftMs = next - offsetMs;
    }
    offsetMs = next;
    calibrated = true;
    calibratedAt = Date.now();
    calibrations += 1;
    return true;
  } catch {
    return false;
  }
}

/**
 * 启动全局时钟校准，并挂上每三小时一次的自动校准。返回清理函数。
 * 重复调用是安全的：已有定时器时不会再挂一个。
 */
let timer: ReturnType<typeof setInterval> | null = null;

export function startGlobalClock(): () => void {
  void calibrateClock();
  if (timer === null) {
    timer = setInterval(() => {
      void calibrateClock();
    }, RECALIBRATE_MS);
  }
  return () => {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  };
}

const pad = (n: number) => String(n).padStart(2, "0");

/** 24 小时制时分秒，例：14:42:09。 */
export function formatHMS(d: Date): string {
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 公历带秒，例：2026年12月28日 14:42:09。与「请求重发」页时钟同格式。 */
export function formatCivil(d: Date): string {
  return `${d.getFullYear()}年${pad(d.getMonth() + 1)}月${pad(d.getDate())}日 ${formatHMS(d)}`;
}

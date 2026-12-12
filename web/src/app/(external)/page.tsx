"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";

// 首页只做一件事：跳到 /function/tasks。
//
// 这里不能用 next/navigation 的 redirect()：next.config.mjs 配了 output: "export"
//（纯静态导出，没有服务端运行时），redirect() 在构建期抛 NEXT_REDIRECT，
// Next.js 把它渲染成 <html id="__next_error__"> 错误页——访问首页会直接看到报错，
// 而 /login 等其它页面完全正常。
//
// 客户端跳转在静态导出下能正常产出 HTML，浏览器加载后由 router 完成跳转。
export default function Home() {
  const router = useRouter();

  useEffect(() => {
    router.replace("/function/tasks");
  }, [router]);

  return (
    <main style={{ padding: "2rem", fontFamily: "system-ui, sans-serif" }}>
      <p>正在跳转到任务列表…</p>
      {/* JS 不可用时的降级：至少给一个能点的链接。 */}
      <p>
        <a href="/function/tasks">如果没有自动跳转，请点这里</a>
      </p>
    </main>
  );
}

package icpquery

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Domren/jingwei/captcha"
)

// 浏览器驱动的备案查询（2026-12-03 真实校准，2026-12 批量架构重写）。
//
// 单次浏览器会话完成整批查询（对齐真人操作节奏）：
//   - 一个浏览器 + 一个 context 跑全部企业：JSL WAF 只过一次（cookie 复用），
//     每家企业开新 page（同 context，cookie 继续生效）；
//   - 滑块验证码失败在页面内原地重试（重导出图→重求解→重拖），绝不重启会话
//     ——真人拖错一次也就 2 秒后再拖；
//   - 全流程事件驱动轮询（200-300ms 间隔），无固定 sleep。
//
// 校准依据（beian.miit.gov.cn 实测）：
//   - 查询页 #/Integrated/index：input[placeholder^="ICP备案查询"] + 搜索按钮
//   - 滑块：主图 500x190、拼块 70x70、把手 .sildeblock
//   - 结果页 #/Integrated/recordQuery：行=序号/单位名称/性质/服务备案号/审核日期/详情
//   - 详情页：网站域名（可能是 IP 形态）+ ICP备案/许可证号

// BrowserRun 一次（单家企业）浏览器查询的结果。
type BrowserRun struct {
	Version  string   `json:"version"`
	Missing  bool     `json:"missing"` // node/playwright 不可用
	Err      string   `json:"error,omitempty"`
	Records  []Record `json:"records"`
	NoRecord bool     `json:"no_record,omitempty"` // 确认无备案（查询成功但无记录）
	Log      string   `json:"log,omitempty"`
}

// beianBrowserScript 是 node 侧批量脚本。
// 输入: {"companies":[...], "slider_tries":8, "gap_ms":2500}
// stdout 逐行事件（每行一个 JSON）：
//
//	{"type":"need_slider","company":...}              → Go 写 slider-distance.txt
//	{"type":"company_done","company":...,"records":..,"total":N,"elapsed_ms":..}
//	{"type":"company_error","company":...,"error":"..."}
//	{"type":"done","ok":N,"fail":M}
//
// stderr 是人类可读日志。脚本内禁止反引号（Go 原始字符串包裹）。
const beianBrowserScript = `'use strict';
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const input = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));

// pickList：工信部查询接口的形状不固定（params.list / list / records / data.*），
// 2026-12 起观察到 params.list 有时缺失，按优先级逐个试，拿到数组即用。
function pickList(j) {
  if (!j) return null;
  const cands = [
    j.list, j.records,
    j.params && j.params.list, j.params && j.params.records,
    j.data && j.data.list, j.data && j.data.records,
    j.params && j.params.data && j.params.data.list,
    j.params && j.params.data && j.params.data.records,
    Array.isArray(j.params) ? j.params : null,
  ];
  for (const c of cands) if (Array.isArray(c)) return c;
  return null;
}
const OUT = process.argv[3] || '.';
const jlog = (...a) => console.error('[beian]', ...a);
const emit = (obj) => process.stdout.write(JSON.stringify(obj) + '\n');
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// ── 页内缺口求解（固定窗口版）──────────────────────────────────────────
// MIIT 滑块机制（2026-12 用户实证）：缺口 = 主图上 70×70 的完整纯灰矩形
// （四个顶点连起来，内部全是纯灰）；拼块在主图最左 x=0；drag = 缺口左缘 x。
// 求解 = 固定 70×70 窗口从左到右扫描，四顶点+四边+内部采样全纯灰即命中。
// solveViaPlatform 导出主图/拼块让 Go 侧用 captcha.SolveSlider（模板匹配）求距离。
// 这是 2026-12-03 实测成功过的路径；页内「找灰方块」算法校验一直不过，已弃用。
async function solveViaPlatform(page, company, attempt) {
  const imgs = await page.evaluate(() => {
    const all = Array.from(document.querySelectorAll('img'));
    const main = all.find(i => i.naturalWidth === 500 && i.naturalHeight === 190);
    const piece = all.find(i => i.naturalWidth === 70 && i.naturalHeight === 70);
    if (!main || !piece) return null;
    // data URI 形如 data:image/png;base64,XXXX；取逗号后的裸 base64。
    const raw = (s) => { const i = s.indexOf(','); return i < 0 ? s : s.slice(i + 1); };
    return { main: raw(main.src), piece: raw(piece.src) };
  });
  if (!imgs) return null;
  fs.writeFileSync(path.join(OUT, 'cap-main.b64'), imgs.main);
  fs.writeFileSync(path.join(OUT, 'cap-piece.b64'), imgs.piece);
  emit({ type: 'need_slider', company: company, attempt: attempt });
  const distFile = path.join(OUT, 'slider-distance.txt');
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (fs.existsSync(distFile)) {
      const raw = fs.readFileSync(distFile, 'utf8').trim();
      fs.unlinkSync(distFile); // 消费掉，避免下次读到旧值
      const d = parseInt(raw, 10);
      return isNaN(d) || d < 0 ? null : { dist: d, mode: 'platform' };
    }
    await sleep(100);
  }
  return null;
}

async function solveDistanceInPage(page) {
  return await page.evaluate(async () => {
    const imgs = Array.from(document.querySelectorAll('img'));
    const main = imgs.find(i => i.naturalWidth === 500 && i.naturalHeight === 190);
    const piece = imgs.find(i => i.naturalWidth === 70 && i.naturalHeight === 70);
    if (!main || !piece) return null;
    const mr = main.getBoundingClientRect(), pr = piece.getBoundingClientRect();
    const xoff = Math.round(pr.left - mr.left);
    const load = (src) => new Promise(res => { const im = new Image(); im.onload = () => res(im); im.onerror = () => res(null); im.src = src; });
    let mainImg = null;
    for (let k = 0; k < 6 && !mainImg; k++) {
      mainImg = await load(main.src);
      if (!mainImg) await new Promise(r => setTimeout(r, 300));
    }
    if (!mainImg) return null;
    const W = 500, H = 190;
    const c = document.createElement('canvas'); c.width = W; c.height = H;
    const ctx = c.getContext('2d');
    ctx.drawImage(mainImg, 0, 0, W, H);
    const px = ctx.getImageData(0, 0, W, H).data;

    // 缺口 = 70x70 的浅灰实心方块。固定窗口滑窗扫描：要求窗口内绝大多数像素
    // 是「近中性灰」（通道差<=30、亮度 40..235），且窗口外环带明显不灰。
    // 离线对三张真实失败截图验证：定位误差 <=3px（旧连通域+bbox 版偏 14~32px）。
    const S = 70;
    const isGray = (x, y) => {
      const i = (y * W + x) * 4;
      const r = px[i], g = px[i + 1], b = px[i + 2];
      const mx = Math.max(r, g, b), mn = Math.min(r, g, b);
      if (mx - mn > 30) return false;
      const gy = 0.299 * r + 0.587 * g + 0.114 * b;
      return gy >= 40 && gy <= 235;
    };
    // 采样网格固定：每 3px 一点，共 NX*NY 个样本。用「剩余样本全命中也不达标」
    // 提前跳出，绝大多数非缺口窗口扫十几个点就淘汰（实测快 5~10 倍）。
    const STEP = 3;
    const NX = Math.ceil(S / STEP);
    const NY = Math.ceil(S / STEP);
    const TOTAL = NX * NY;
    const MIN_HITS = Math.ceil(TOTAL * 0.93);
    let best = null, bestScore = -Infinity;
    for (let y = 0; y + S <= H; y += 2) {
      for (let x = 0; x + S <= W; x += 2) {
        let cnt = 0, tot = 0, dead = false;
        for (let iy = 0; iy < NY; iy++) {
          const dy = iy * STEP;
          for (let ix = 0; ix < NX; ix++) {
            const dx = ix * STEP;
            tot++;
            if (isGray(x + dx, y + dy)) {
              cnt++;
            } else if (cnt + (TOTAL - tot) < MIN_HITS) {
              dead = true; // 后面全命中也不够 93%，直接淘汰
              break;
            }
          }
          if (dead) break;
        }
        if (dead) continue;
        const fill = cnt / tot;
        if (fill < 0.93) continue;
        // 环带：窗口外扩 6px 的上/下两条边，灰占比应明显低于窗口内。
        let rc = 0, rt = 0;
        for (let d = -6; d < S + 6; d += 2) {
          for (const sy of [y - 4, y + S + 3]) {
            if (sy < 0 || sy >= H) continue;
            const sx = x + d;
            if (sx < 0 || sx >= W) continue;
            rt++;
            if (isGray(sx, sy)) rc++;
          }
        }
        const ringFill = rt > 0 ? rc / rt : 0;
        const score = fill - ringFill;
        if (score > bestScore) {
          bestScore = score;
          best = { x: x, y: y, score: score };
        }
      }
    }
    if (!best || bestScore < 0.5) return null; // 没有明显灰方块
    return {
      dist: best.x - xoff,
      bestX: best.x,
      bestY: best.y,
      mode: 'graySquare',
      scale: mr.width / W,
    };
  });
}

// ── 验证码状态机 ──────────────────────────────────────────────────────
// 实测（2026-12）：拖错一次后验证码组件整个销毁 + 搜索按钮锁死；真人拖错后
// 是「重新点搜索」拿新验证码。因此失败重试 = 重新填企业名 + 重新点搜索（触发
// 新验证码），绝不在已销毁的组件上空气拖拽。
// captchaState: 'slider'（验证码在场）/ 'destroyed'（组件销毁，需重新搜索）/
// 'passed'（通过——出现数据行；URL 会残留跳转痕不能作为判定，实测误导过）。
async function captchaState(page) {
  const sliderText = await page.locator('text=向右拖动滑块填充拼图').count();
  if (sliderText > 0) return 'slider';
  // 数据行 = 表格里有以数字开头的行（序号列）。「暂无数据」不算。
  const rows = await page.evaluate(() => {
    const els = Array.from(document.querySelectorAll('tr, .el-table__row, [class*=row]'));
    for (const r of els) {
      const tds = Array.from(r.querySelectorAll('td')).map(td => td.innerText.trim());
      if (tds.length >= 5 && tds[0] && !isNaN(parseInt(tds[0]))) return true;
    }
    return false;
  });
  if (rows) return 'passed';
  // 滑块文案消失、但主图还在 = 刚通过验证，结果尚未渲染。此前只看数据行，
  // 「通过但暂无备案」会被误判成失败，同图反复重拖白烧校验机会。
  const hasMain = await page.locator('img').evaluateAll(imgs =>
    imgs.some(i => i.naturalWidth === 500 && i.naturalHeight === 190));
  return hasMain ? 'passed' : 'destroyed';
}

// reloadPage: 失败 = 立即整页刷新重来（用户要求，零等待）。
// 刷新后前端全新、按钮立即可用，直接重填重搜。
// 拿到一张新验证码图。优先「再点一次搜索」——它会重新调 getCheckImagePoint
// 换新图，省掉整页刷新的 2~3s；只有重搜拿不到图时才回退到 reload。
async function reloadPage(page, company) {
  const inputSel = 'input[placeholder^="ICP备案查询"]';
  const capSel = 'text=向右拖动滑块填充拼图';
  try {
    if ((await page.locator(inputSel).count()) > 0) {
      await page.fill(inputSel, company);
      const btn = page.locator('button:has-text("搜索"), button:has-text("查询")').first();
      if (await btn.isEnabled()) {
        await btn.click();
        let n = 0;
        while (n < 25) {
          if ((await page.locator(capSel).count()) > 0) return true;
          if ((await page.locator('tr, .el-table__row, [class*=row]').count()) > 0) return true;
          await sleep(120);
          n++;
        }
      }
    }
  } catch (_) {}
  // 回退：整页刷新（会话状态异常时才走这里）。
  await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
  let ok = false;
  const dl = Date.now() + 15000;
  while (Date.now() < dl) {
    if ((await page.locator(inputSel).count()) > 0) { ok = true; break; }
    await sleep(200);
  }
  if (!ok) return false;
  await page.fill(inputSel, company);
  await sleep(120);
  const btn = page.locator('button:has-text("搜索"), button:has-text("查询")').first();
  await btn.click();
  return true;
}

// ── 滑块：每次都重新检测距离 → 拟人拖拽；失败后经 retrigger 重新触发 ────
// 每轮对当前图重新求解；同图（哈希相同）不重拖（同图必然同样错答案，只烧
// 校验机会）；求解失败/图未加载 = 重触发拿新图。
async function solveAndDrag(page, company, tries) {
  // 直接监听 checkImage 响应：这是服务端对滑块的真实判定，比页面文案可靠。
  let dragCheckCode = null;
  let dragCheckBody = null;
  let dragCheckOK = false;
  let dragCheckSeen = false;
  page.on('response', async (resp) => {
    try {
      if (resp.url().includes('/image/getCheckImagePoint')) {
        const j = await resp.json().catch(() => null);
        if (j && j.params && j.params.uuid) page.__uuid = j.params.uuid;
      }
      if (resp.url().includes('queryByCondition') || resp.url().includes('/icpAbbreviateInfo/')) {
        const j = await resp.json().catch(() => null);
        page.__qBody = j ? JSON.stringify(j).slice(0, 600) : null;
        const picked = pickList(j);
        // 标记来源：自动查询（页面自己发的）可信度高于「会话直查」（sign 可能失效）。
        if (picked) { page.__qList = picked; page.__qAuto = true; }
      }
      if (resp.url().includes('/api/image/checkImage')) {
        const j = await resp.json().catch(() => null);
        if (j && typeof j.code === 'number') dragCheckCode = j.code;
        if (j) {
          dragCheckBody = JSON.stringify(j).slice(0, 200);
          page.__checkBody = dragCheckBody;
          dragCheckOK = j.success === true && typeof j.params === 'string' && j.params !== '';
          dragCheckSeen = true;
          if (dragCheckOK) page.__sign = j.params;
        }
      }
    } catch (_) {}
  });
  let lastHash = null;
  for (let t = 1; t <= tries; t++) {
    dragCheckOK = false;
    dragCheckSeen = false;
    dragCheckCode = null;
    let st = await captchaState(page);
    if (st === 'passed') return true;
    if (st === 'destroyed') {
      const ok = await reloadPage(page, company);
      if (!ok) { jlog(company + ' 第 ' + t + ' 次重新触发验证码失败'); return false; }
      st = await captchaState(page);
      if (st === 'passed') return true;
      if (st !== 'slider') { jlog(company + ' 第 ' + t + ' 次重新触发后仍无验证码'); return false; }
    }
    // 先等主图真正渲染完（naturalWidth=500 且 complete），最多 8s。
    const imgReady = async () => {
      const wl = Date.now() + 8000;
      while (Date.now() < wl) {
        const ok = await page.evaluate(() => {
          const imgs = Array.from(document.querySelectorAll('img'));
          const m = imgs.find(i => i.naturalWidth === 500 && i.naturalHeight === 190);
          return !!m && m.complete && m.src.length > 1000;
        });
        if (ok) return true;
        await sleep(200);
      }
      return false;
    };
    if (!(await imgReady())) {
      jlog(company + ' 第 ' + t + ' 次图未就绪，立即刷新重来');
      await reloadPage(page, company);
      continue;
    }
    // 图哈希：同图不重拖（重烧校验机会），直接刷新拿新图。
    const hash = await page.evaluate(() => {
      const imgs = Array.from(document.querySelectorAll('img'));
      const main = imgs.find(i => i.naturalWidth === 500 && i.naturalHeight === 190);
      return main ? main.src.length + ':' + main.src.slice(-48) : null;
    });
    if (!hash) { jlog(company + ' 第 ' + t + ' 次无验证码图，立即刷新重来'); await reloadPage(page, company); continue; }
    if (hash === lastHash) {
      jlog(company + ' 第 ' + t + ' 次图未刷新（同图），立即刷新拿新图');
      await reloadPage(page, company);
      continue;
    }
    // 工信部缺口是纯灰方块（内容被抠掉），无纹理可匹配 —— captcha.SolveSlider
    // 模板匹配在这种图上 confidence 极低、距离偏差 150px+（实测）。主用页内
    // 灰方块定位（截图核对与真实缺口左缘误差 <5px），平台求解仅作兜底。
    let solved = await solveDistanceInPage(page);
    if (!solved || solved.err) {
      jlog(company + ' 第 ' + t + ' 次灰方块算法无结果，回退平台模板匹配');
      solved = await solveViaPlatform(page, company, t);
    }
    if (!solved || solved.err) {
      // 求解失败也要截图（人工核查缺口到底长什么样），直接发事件入 PG。
      try {
        const shotImg = page.locator('img').nth(1);
        const shotBuf = await shotImg.screenshot({ type: 'png' });
        emit({ type: 'captcha_shot', company: company, attempt: t, kind: 'fail',
               mode: (solved && solved.mode) || '', dist: 0, png: shotBuf.toString('base64') });
      } catch (e) {}
      jlog(company + ' 第 ' + t + ' 次求解失败: ' + (solved ? solved.err : 'null') + '，立即刷新重来（截图已入库）');
      await reloadPage(page, company);
      continue;
    }
    lastHash = hash;
    const dist = solved.dist;
    const scale = solved.scale || 1; // CSS px / 逻辑 px
    const distCss = Math.round(dist * scale); // 鼠标拖拽用 CSS 像素
    // 截图入 PG：drag<距离>px 主图，供人工核查缺口位置（上限 1 万张，超出覆盖最旧）。
    try {
      const shotImg = page.locator('img').nth(1); // 500x190 主图
      const shotBuf = await shotImg.screenshot({ type: 'png' });
      emit({ type: 'captcha_shot', company: company, attempt: t, kind: 'drag',
             mode: solved.mode, dist: distCss, png: shotBuf.toString('base64') });
    } catch (e) { jlog('截图失败: ' + e.message); }
    jlog(company + ' 第 ' + t + ' 次求解: ' + dist + 'px × scale=' + scale.toFixed(3) + ' = ' + distCss + 'px (' + solved.mode + ')');
    const hb = await page.locator('.sildeblock').boundingBox();
    if (!hb) {
      // 无把手但 slider 文本还在：布局异常，重新触发。
      await reloadPage(page, company);
      continue;
    }
    const sx = hb.x + hb.width / 2, sy = hb.y + hb.height / 2;
    await page.mouse.move(sx, sy);
    await page.mouse.down();
    await sleep(90);
    // 优先按 Go 侧 captcha.HumanTrack 生成的拟人轨迹拖拽（缓入缓出+过冲回摆），
    // 这是之前成功过的路径；没有轨迹文件时回退到手写匀速轨迹。
    const trackFile = path.join(OUT, 'slider-track.json');
    let track = null;
    try {
      if (fs.existsSync(trackFile)) {
        track = JSON.parse(fs.readFileSync(trackFile, 'utf8'));
        fs.unlinkSync(trackFile);
      }
    } catch (e) { jlog('轨迹读取失败: ' + e.message); }
    if (track && track.length > 1) {
      for (const pt of track) {
        await page.mouse.move(sx + pt.x, sy + pt.y, { steps: 1 });
        if (pt.t > 0) await sleep(pt.t);
      }
    } else {
      // 页内拟人轨迹（与 captcha.HumanTrack 同思路）：缓入缓出 + 过冲回摆。
      const points = 20 + Math.floor(Math.random() * 8);
      const over = distCss > 40 ? 2 + Math.floor(Math.random() * 4) : 0;
      const ease = (t) => t < 0.5 ? 4*t*t*t : 1 - Math.pow(-2*t+2, 3)/2;
      let prevX = 0;
      for (let i = 0; i < points; i++) {
        const t = i / (points - 1);
        let x = Math.round(ease(t) * (distCss + over));
        if (t > 0.88) {
          const back = (t - 0.88) / 0.12;
          x = Math.round((distCss + over) - back * over);
        }
        if (i === points - 1) x = distCss;
        await page.mouse.move(sx + x, sy + (Math.floor(Math.random()*5)-2), { steps: 1 });
        prevX = x;
        await sleep(20 + Math.random() * 30);
      }
    }
    await sleep(120);
    await page.mouse.up();
    // 判定以 checkImage 响应为准：通常 300ms 内到达，最多等 1.5s。
    // 之前用页面文案猜 passed 要等满 3s，还会把成功误判成失败。
    const rl = Date.now() + 1500;
    while (!dragCheckSeen && Date.now() < rl) {
      await sleep(80);
    }
    jlog(company + ' checkImageBody=' + dragCheckBody);

    // 只有服务端 success=true 且下发 sign 才算真通过。code 恒为 200，
    // 失败时是 {code:200, success:false, msg:"校验图片信息失败"}。
    if (dragCheckOK) {
      jlog(company + ' 滑块通过（第 ' + t + ' 次, ' + distCss + 'px）—真值=' + distCss);
      return true;
    }
    jlog(company + ' 第 ' + t + ' 次未通过（' + distCss + 'px, success=false）→ 立即刷新重来');
    await reloadPage(page, company);
  }
  return false;
}

// ── 单家企业查询（含 token 过期重载重试）───────────────────────────────
// 校验端点 hlwicpfwc.miit.gov.cn/api/image/checkImage 的业务 token 只有
// 5 分钟寿命（auth expire=300000）；过期后拖拽全部 401「token格式非法」，
// 距离根本不被判定（2026-12 实测）。对策：拖拽失败时探测响应是否 401 类，
// 是则整页 reload 换新 token 再重试本家（每家最多 reload 2 次）。
async function queryOne(context, company, budgetMs, sliderTries) {
  const t0 = Date.now();
  const page = await context.newPage();
  // 挂响应监听：捕 checkImage 的非 2xx 业务码，供 token 判定。
  let lastCheckCode = null;
  page.on('response', async (resp) => {
    try {
      if (resp.url().includes('/api/image/checkImage')) {
        const j = await resp.json().catch(() => null);
        if (j && typeof j.code === 'number') lastCheckCode = j.code;
      }
    } catch (_) {}
  });
  try {
    await page.setViewportSize({ width: 1440, height: 900 });
    // 每家企业都从全新导航开始（用户要求）：页面级刷新保证拿到新鲜 auth token
    // （token 5 分钟寿命）与干净的前端状态；JSL cookie 在 context 级复用不受影响。
    await page.goto('https://beian.miit.gov.cn/#/Integrated/index', { waitUntil: 'domcontentloaded', timeout: 30000 });
    // 等输入框（JSL 已过、cookie 复用时几乎立即出现）。300ms 轮询。
    const inputSel = 'input[placeholder^="ICP备案查询"]';
    let ok = false;
    const dl = Date.now() + 30000;
    while (Date.now() < dl) {
      if ((await page.locator(inputSel).count()) > 0) { ok = true; break; }
      await sleep(300);
    }
    if (!ok) throw new Error('查询输入框未出现（JSL 或改版）');
    await page.fill(inputSel, company);
    await sleep(250);
    // 搜索按钮 disabled 时：等待至多 8s；仍锁死则本页作废（下家换新页面）。
    const btn = page.locator('button:has-text("搜索"), button:has-text("查询")').first();
    const bl = Date.now() + 8000;
    while (await btn.isDisabled()) {
      if (Date.now() > bl) throw new Error('搜索按钮持续 disabled（会话被风控锁定，本家跳过）');
      await sleep(500);
    }
    await btn.click();
    // 等滑块图或结果表出现（1s 轮询粒度里 300ms）。
    let appeared = false;
    const wl = Date.now() + 15000;
    while (Date.now() < wl) {
      const cap = await page.locator('text=向右拖动滑块填充拼图').count();
      const rows = await page.locator('tr, .el-table__row, [class*=row]').count();
      if (cap > 0 || rows > 0) { appeared = true; break; }
      await sleep(150);
    }
    if (!appeared) throw new Error('搜索后既无验证码也无结果');
    // 滑块（出现的话）：失败时区分 token 401（重载换 token 重试）与普通距离失败。
    let reloads = 0;
    for (;;) {
      if ((await page.locator('text=向右拖动滑块填充拼图').count()) === 0) break;
      lastCheckCode = null;
      const okS = await solveAndDrag(page, company, sliderTries);
      if (okS) break;
      // 判定失败原因：lastCheckCode===401 → token 过期，整页重载换新 token 重试。
      if (lastCheckCode === 401 && reloads < 2) {
        reloads++;
        jlog(company + ' 拖拽校验 401（token 过期），重载页面换 token 后重试（第 ' + reloads + ' 次）');
        await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
        let rdy = false;
        const rdl = Date.now() + 30000;
        while (Date.now() < rdl) {
          if ((await page.locator(inputSel).count()) > 0) { rdy = true; break; }
          await sleep(400);
        }
        if (!rdy) throw new Error('token 重载后输入框未出现');
        await page.fill(inputSel, company);
        await sleep(300);
        const btn2 = page.locator('button:has-text("搜索"), button:has-text("查询")').first();
        await btn2.click();
        let cap2 = false;
        const c2l = Date.now() + 12000;
        while (Date.now() < c2l) {
          if ((await page.locator('text=向右拖动滑块填充拼图').count()) > 0) { cap2 = true; break; }
          if ((await page.locator('tr, .el-table__row, [class*=row]').count()) > 0) break;
          await sleep(300);
        }
        if (!cap2) break; // 直接出结果
        continue;
      }
      throw new Error('滑块 ' + sliderTries + ' 次未通过' + (lastCheckCode ? '（校验码 ' + lastCheckCode + '）' : ''));
    }
    // 滑块通过后前端通常会自己重新查询；若 3 秒内没见到查询响应，主动点一次
    // 搜索（此时 checkImage 已把新 sign 写进前端 store），避免偶发不自动查询。
    let waited = 0;
    while (waited < 3000 && !page.__qList) {
      await sleep(300);
      waited += 300;
    }
    if (!page.__qList) {
      // 前端状态机没自动查询（checkImage 响应缺 success 字段时会发生）：
      // 直接用页面会话发查询请求，headers 带 uuid/sign，绕开前端。
      try {
        if (page.__uuid && page.__sign) {
          jlog(company + ' 未自动查询，用会话直发查询（uuid/sign 已捕获）');
          await page.evaluate(async (args) => {
            const r = await fetch('/pquery/icpAbbreviateInfo/queryByCondition', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', uuid: args.uuid, sign: args.sign },
              body: JSON.stringify({ pageNum: 1, pageSize: 10, unitName: args.company, serviceType: 1 }),
            });
            const j = await r.json().catch(() => null);
            window.__directList = (j && j.params && Array.isArray(j.params.list)) ? j.params.list : null;
          }, { uuid: page.__uuid, sign: page.__sign, company: company });
          const direct = await page.evaluate(() => window.__directList);
          if (direct) { page.__qList = direct; page.__qDirect = true; }
        } else {
          jlog(company + ' 缺 uuid/sign，无法直查（uuid=' + !!page.__uuid + ' sign=' + !!page.__sign + ' paramsType=' + page.__checkParamsType + ' body=' + page.__checkBody + '）');
        }
      } catch (e) { jlog(company + ' 直查失败: ' + e.message); }
    }
    // 有接口数据就直接往下走（表格渲染比接口慢，不必等 DOM）；
    // 没抓到接口响应时才回退到等表格行，最多 8s。
    let rowsReady = Array.isArray(page.__qList);
    const rl = Date.now() + 8000;
    while (!rowsReady && Date.now() < rl) {
      if ((await page.locator('tr, .el-table__row, [class*=row]').count()) > 0) { rowsReady = true; break; }
      await sleep(150);
    }
    if (!rowsReady && !(page.__qList && page.__qList.length > 0)) throw new Error('验证码后无结果（该单位可能无备案）');
    const rows = await page.evaluate(() => {
      const els = Array.from(document.querySelectorAll('tr, .el-table__row, [class*=row]'));
      return els.map(r => Array.from(r.querySelectorAll('td')).map(td => td.innerText.trim()).filter(Boolean))
        .filter(a => a.length >= 5);
    });
    // 结果判定（2026-12 用户口径重写）：
    //   「确认无备案」必须有可靠佐证 —— 接口明确返回空列表 且 页面渲染出可见空态，
    //   或无接口响应但页面有可见空态（真实空态）。二者都没有，一律判「查询失败」，
    //   绝不冒充无备案。此前「空列表无条件判无备案」「无响应靠页面文案猜无备案」，
    //   导致真实有备案的单位被大批误判（云端 96% 无备案的失真即源于此）。
    const apiList = page.__qList;
    const records = [];
    // 空态检测：只认「可见」的明确空态文案，避免命中被 CSS 隐藏的默认占位元素。
    const detectEmptyState = async () => {
      return await page.evaluate(() => {
        const sels = '.el-table__empty-text, .ant-empty-description, .empty-text, .no-data, .el-empty__description';
        const visible = (el) => {
          if (!el) return false;
          const st = window.getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) return false;
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        };
        for (const el of Array.from(document.querySelectorAll(sels))) {
          if (visible(el) && el.innerText && el.innerText.trim()) return el.innerText.trim();
        }
        const body = document.body ? document.body.innerText : '';
        const m = body.match(/暂无数据|暂无查询结果|没有找到|未查询到|无相关数据|查询结果为空/);
        return m ? m[0] : '';
      }).catch(() => '');
    };
    // 1) 有接口记录 → 有备案（可靠，直接返回）。
    if (Array.isArray(apiList) && apiList.length > 0) {
      const seenRec = {};
      for (const it of apiList) {
        const key = (it.serviceLicence || '') + '|' + (it.unitName || '');
        if (seenRec[key]) continue;
        seenRec[key] = 1;
        records.push({
          unitName: it.unitName || '',
          unitNature: it.natureName || '',
          siteLicense: it.serviceLicence || '',
          siteDomain: it.domain || '',
          mainLicense: it.mainLicence || '',
          updateDate: it.updateRecordTime || '',
          serviceType: it.contentTypeName || '',
        });
      }
      jlog(company + ' 接口返回 ' + apiList.length + ' 条（去重后 ' + records.length + '），域名: ' + records.map(r => r.siteDomain).join(','));
      return { records, noRecord: false };
    }
    // 2) 接口没抓到响应（apiList=null）→ 回退表格解析（表格有记录仍算有备案）。
    if (!Array.isArray(apiList)) {
      jlog(company + ' 接口无数据，回退表格解析（行数 ' + rows.length + '）');
      const seenRec = {};
      for (const r of rows) {
        if (r[0] && !isNaN(parseInt(r[0]))) {
          const key = (r[3] || '') + '|' + (r[1] || '');
          if (seenRec[key]) continue;
          seenRec[key] = 1;
          records.push({ unitName: r[1], unitNature: r[2], siteLicense: r[3], updateDate: r[4] });
        }
      }
      // 详情页抓「网站域名」+ 主体备案号（表格兜底时才需要；失败不阻断）。
      if (records.length > 0) {
        try {
          await page.locator('text=详情').first().click();
          await sleep(1500);
          const body = await page.evaluate(() => document.body.innerText);
          const m = body.match(/网站域名：\s*\n?\s*([^\n]+)/);
          if (m && m[1]) { const dom = m[1].trim(); for (const rec of records) rec.siteDomain = dom; }
          const ml = body.match(/ICP备案\/许可证号：\s*\n?\s*([^\n]+)/);
          if (ml && ml[1]) for (const rec of records) rec.mainLicense = ml[1].trim();
        } catch (e) { jlog(company + ' 详情页抓取失败（不影响记录）: ' + e.message); }
      }
      if (records.length > 0) return { records, noRecord: false };
    }
    // 3) 到这里既无接口记录也无表格记录。区分「确认无备案」与「查询失败」：
    //    - 会话直查（sign/uuid 可能失效，接口对无效请求返回空而非报错）的空不可信 → 判失败；
    //    - 其余情况必须有「可见空态」佐证才算确认无备案。
    if (page.__qDirect) {
      jlog(company + ' 会话直查返回空列表（sign 有效性不可信）→ 判为查询失败，不冒充无备案');
      throw new Error('会话直查返回空列表，无法确认无备案，判为查询失败');
    }
    const emptyTxt = await detectEmptyState();
    if (emptyTxt) {
      jlog(company + ' 可见空态（' + emptyTxt + '）→ 判定确认无备案');
      return { records: [], noRecord: true };
    }
    jlog(company + ' 无接口记录且无可见空态，判为查询失败（响应体片段=' + String(page.__qBody || '(null)').slice(0, 200) + '）');
    throw new Error('查询无结果且无可见空态佐证（接口改版/风控/未授权），判为查询失败，不冒充无备案');
  } finally {
    try { await page.close(); } catch (_) {}
    void budgetMs;
  }
}

(async () => {
  // 完整版 Chromium new headless（headless-shell 会被 JSL 识别下发空白页）。
  const baseArgs = ['--no-sandbox', '--disable-blink-features=AutomationControlled'];
  let browser = null;
  const paths = [];
  if (process.env.JW_BEIAN_CHROME) paths.push(process.env.JW_BEIAN_CHROME);
  try {
    const cacheDir = (process.env.PLAYWRIGHT_BROWSERS_PATH || (require('os').homedir() + '/.cache/ms-playwright'));
    for (const d of fs.readdirSync(cacheDir)) {
      if (/^chromium-\d+$/.test(d)) {
        for (const sub of ['chrome-linux64', 'chrome-linux']) {
          const p = path.join(cacheDir, d, sub, 'chrome');
          try { if (fs.statSync(p).isFile()) paths.push(p); } catch (_) {}
        }
      }
    }
  } catch (_) {}
  // 有头/无头：JW_BEIAN_HEADLESS=1 无头（默认）；=0 有头（WSLg 下窗口弹窗到
  // Windows 桌面，用户可亲眼看到操作过程）。
  const headless = process.env.JW_BEIAN_HEADLESS !== '0';
  for (const p of paths) {
    try { browser = await chromium.launch({ executablePath: p, headless: headless, args: baseArgs }); jlog('chrome: ' + p + (headless ? ' (headless)' : ' (headed)')); break; }
    catch (e) { jlog('chrome 启动失败 ' + p + ': ' + e.message); }
  }
  if (!browser) { browser = await chromium.launch({ headless: headless, args: baseArgs }); jlog('使用默认浏览器通道' + (headless ? '' : ' (headed)')); }
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    locale: 'zh-CN',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  });
  const companies = input.companies || [];
  const sliderTries = input.slider_tries || 8;
  const gapMs = input.gap_ms != null ? input.gap_ms : 2500;
  let ok = 0, fail = 0;
  try {
    for (let i = 0; i < companies.length; i++) {
      const company = companies[i];
      const t0 = Date.now();
      try {
        const qr = await queryOne(context, company, 90000, sliderTries);
        const records = (qr && qr.records) || [];
        ok++;
        emit({ type: 'company_done', company: company, records: records, total: records.length, no_record: !!(qr && qr.noRecord), elapsed_ms: Date.now() - t0 });
        jlog('[' + (i + 1) + '/' + companies.length + '] ' + company + (qr && qr.noRecord ? ' ✓ 无备案' : ' ✓ ' + records.length + ' 条') + ', ' + ((Date.now() - t0) / 1000).toFixed(1) + 's');
      } catch (e) {
        fail++;
        emit({ type: 'company_error', company: company, error: String(e && e.message || e), elapsed_ms: Date.now() - t0 });
        jlog('[' + (i + 1) + '/' + companies.length + '] ' + company + ' ✗ ' + (e && e.message));
      }
      if (i < companies.length - 1 && gapMs > 0) await sleep(gapMs);
    }
  } finally {
    emit({ type: 'done', ok: ok, fail: fail });
    await browser.close();
  }
})().catch(e => { emit({ type: 'done', ok: 0, fail: 1, fatal: String(e && e.message || e) }); });
`

// browserResolveOnce 缓存 node/playwright 解析（与 browser_xss.go 相同的语义）。
var (
	browserResolveOnce sync.Once
	browserNode        string
	browserModule      string
	browserResolveErr  error
)

func resolveBrowser() (string, string, error) {
	browserResolveOnce.Do(func() {
		node, err := exec.LookPath("node")
		if err != nil {
			browserResolveErr = errors.New("node 不可用，无法做浏览器备案查询")
			return
		}
		module := strings.TrimSpace(os.Getenv("JW_PLAYWRIGHT_MODULE"))
		candidates := []string{module}
		if module == "" {
			if out, rerr := exec.Command(node, "-e", "process.stdout.write(require('path').dirname(require.resolve('playwright')))").Output(); rerr == nil {
				candidates = append(candidates, strings.TrimSpace(string(out)))
			}
			if root, rerr := exec.Command("npm", "root", "-g").Output(); rerr == nil {
				candidates = append(candidates, strings.TrimSpace(string(root)))
			}
		}
		for _, c := range candidates {
			if c == "" {
				continue
			}
			probe := fmt.Sprintf("require.resolve('playwright',{paths:[%q]})", c)
			if rerr := exec.Command(node, "-e", probe).Run(); rerr == nil {
				browserNode, browserModule = node, c
				return
			}
		}
		browserNode = node
		browserResolveErr = errors.New("playwright 模块不可用（需安装 playwright 或设置 JW_PLAYWRIGHT_MODULE）")
	})
	return browserNode, browserModule, browserResolveErr
}

// BrowserBeianAvailable 报告本机能否做浏览器备案查询。
func BrowserBeianAvailable() bool {
	_, _, err := resolveBrowser()
	return err == nil
}

// BatchResult 一批查询的汇总（按企业索引）。
type BatchResult struct {
	Runs    map[string]BrowserRun
	OK      int
	Fail    int
	LogTail string
}

// batchEvent 是脚本 stdout 的事件行。
type batchEvent struct {
	Type      string   `json:"type"`
	Company   string   `json:"company"`
	Records   []Record `json:"records"`
	Total     int      `json:"total"`
	NoRecord  bool     `json:"no_record"` // 接口明确返回空列表：确认无备案（非失败）
	Error     string   `json:"error"`
	ElapsedMS int64    `json:"elapsed_ms"`
	OK        int      `json:"ok"`
	Fail      int      `json:"fail"`
	Fatal     string   `json:"fatal"`
	Attempt   int      `json:"attempt"`
	Kind      string   `json:"kind"` // captcha_shot: drag / fail
	Mode      string   `json:"mode"` // captcha_shot: 求解方式
	Dist      int      `json:"dist"` // captcha_shot: 拖拽距离（CSS px）
	PNG       string   `json:"png"`  // captcha_shot: base64 PNG
}

// CaptchaShot 是一张验证码截图的回调载荷（由 server 落 PG，icpquery 不依赖 db）。
type CaptchaShot struct {
	Source   string
	Company  string
	Attempt  int
	Kind     string
	Mode     string
	Distance int
	Image    []byte
}

var captchaShotSink func(CaptchaShot)

// SetCaptchaShotSink 注册截图落库回调（启动时由 server 注入；未注入时截图丢弃）。
func SetCaptchaShotSink(f func(CaptchaShot)) { captchaShotSink = f }

// QueryByUnitBrowser 查询单家企业（批量接口的单例包装）。
func QueryByUnitBrowser(ctx context.Context, company string) BrowserRun {
	res := QueryBatchBrowser(ctx, []string{company})
	if run, ok := res.Runs[company]; ok {
		return run
	}
	return BrowserRun{Err: "批量查询未返回该企业的结果"}
}

// QueryBatchBrowserParallel 把一批企业分给 concurrency 个分片并发查。
//
// 每个分片走一次 QueryBatchBrowser → 独立 node 进程、独立临时目录、独立 browser 与
// context（cookie/会话互不可见），因此滑块求解、验证码校验、频控额度都彼此独立：
// 单个会话仍是串行（不触发工信部对同一会话的频控），整体吞吐却接近 N 倍。
func QueryBatchBrowserParallel(ctx context.Context, companies []string, concurrency int) BatchResult {
	if concurrency <= 1 || len(companies) <= 1 {
		return QueryBatchBrowser(ctx, companies)
	}
	if concurrency > len(companies) {
		concurrency = len(companies)
	}
	shards := make([][]string, concurrency)
	for i, c := range companies {
		shards[i%concurrency] = append(shards[i%concurrency], c)
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = BatchResult{Runs: make(map[string]BrowserRun, len(companies))}
	)
	for _, shard := range shards {
		if len(shard) == 0 {
			continue
		}
		wg.Add(1)
		go func(sh []string) {
			defer wg.Done()
			r := QueryBatchBrowser(ctx, sh)
			mu.Lock()
			defer mu.Unlock()
			for k, v := range r.Runs {
				out.Runs[k] = v
				if v.Err == "" {
					out.OK++
				} else {
					out.Fail++
				}
			}
		}(shard)
	}
	wg.Wait()
	return out
}

// QueryBatchBrowser 一个浏览器会话串行查完整批企业。
// 每家企业独立超时（脚本内 90s），企业间隔 gapMs（脚本内默认 2.5s，频控防线）。
// 返回 map[企业名]BrowserRun。
func QueryBatchBrowser(ctx context.Context, companies []string) BatchResult {
	var out BatchResult
	node, module, err := resolveBrowser()
	if err != nil {
		out.Runs = make(map[string]BrowserRun, len(companies))
		for _, c := range companies {
			out.Runs[c] = BrowserRun{Missing: true, Err: err.Error()}
		}
		out.Fail = len(companies)
		return out
	}
	clean := make([]string, 0, len(companies))
	for _, c := range companies {
		if c = strings.TrimSpace(c); c != "" {
			clean = append(clean, c)
		}
	}
	if len(clean) == 0 {
		out.Runs = map[string]BrowserRun{}
		return out
	}
	// 总预算：每家 100s + 启动 60s，不给无限等。
	total := time.Duration(len(clean))*100*time.Second + 60*time.Second
	deadline := time.Now().Add(total)
	if d, ok := ctx.Deadline(); !ok || d.After(deadline) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	dir, err := os.MkdirTemp("", "jw-beian-")
	if err != nil {
		out.Runs = map[string]BrowserRun{}
		for _, c := range clean {
			out.Runs[c] = BrowserRun{Err: err.Error()}
		}
		out.Fail = len(clean)
		return out
	}
	defer os.RemoveAll(dir)
	scriptPath := filepath.Join(dir, "beian.cjs")
	if err := os.WriteFile(scriptPath, []byte(beianBrowserScript), 0o600); err != nil {
		out.Runs = map[string]BrowserRun{}
		for _, c := range clean {
			out.Runs[c] = BrowserRun{Err: err.Error()}
		}
		out.Fail = len(clean)
		return out
	}
	raw, _ := json.Marshal(map[string]any{
		"companies":    clean,
		"slider_tries": 8,
		"gap_ms":       800,
	})
	inputPath := filepath.Join(dir, "input.json")
	if err := os.WriteFile(inputPath, raw, 0o600); err != nil {
		out.Runs = map[string]BrowserRun{}
		for _, c := range clean {
			out.Runs[c] = BrowserRun{Err: err.Error()}
		}
		out.Fail = len(clean)
		return out
	}

	cmd := exec.CommandContext(ctx, node, scriptPath, inputPath, dir)
	cmd.Env = append(os.Environ(), "NODE_PATH="+module)
	cmd.Dir = dir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		out.Runs = map[string]BrowserRun{}
		for _, c := range clean {
			out.Runs[c] = BrowserRun{Err: err.Error()}
		}
		out.Fail = len(clean)
		return out
	}
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		out.Runs = map[string]BrowserRun{}
		for _, c := range clean {
			out.Runs[c] = BrowserRun{Err: err.Error()}
		}
		out.Fail = len(clean)
		return out
	}

	runs := make(map[string]BrowserRun, len(clean))
	for _, c := range clean {
		runs[c] = BrowserRun{}
	}
	sawDone := false
	// stderr 实时转发（诊断可见）+ 收集尾部。
	var logMu sync.Mutex
	logTail := make([]byte, 0, 8<<10)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := stderr.Read(buf)
			if n > 0 {
				logMu.Lock()
				logTail = append(logTail, buf[:n]...)
				if len(logTail) > 8<<10 {
					logTail = logTail[len(logTail)-8<<10:]
				}
				logMu.Unlock()
				os.Stderr.Write(buf[:n]) // 实时透出
			}
			if rerr != nil {
				return
			}
		}
	}()
	scanner := newLineScanner(stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev batchEvent
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "need_slider":
			dist, serr := solveSliderFromFiles(dir)
			if serr != nil {
				fmt.Fprintf(os.Stderr, "[icp] solve 失败(%s 第%d次): %v\n", ev.Company, ev.Attempt, serr)
				_ = os.WriteFile(filepath.Join(dir, "slider-distance.txt"), []byte("-1\n"), 0o600)
			} else {
				_ = os.WriteFile(filepath.Join(dir, "slider-distance.txt"),
					[]byte(fmt.Sprintf("%d\n", dist)), 0o600)
				// 拟人轨迹：平台 HumanTrack（缓入缓出 + 过冲回摆 + 轻微 y 抖动）。
				// 之前纯匀速/固定 sleep 的机械轨迹被反爬识别，距离对但校验失败。
				track := captcha.HumanTrack(dist, captcha.TrackOptions{})
				if b, jerr := json.Marshal(track); jerr == nil {
					_ = os.WriteFile(filepath.Join(dir, "slider-track.json"), b, 0o600)
				}
			}
		case "captcha_shot":
			// 截图不再落盘，一律走回调入 PG（上限 1 万张，超出覆盖最旧）。
			if sink := captchaShotSink; sink != nil && ev.PNG != "" {
				img, derr := base64.StdEncoding.DecodeString(ev.PNG)
				if derr != nil {
					fmt.Fprintf(os.Stderr, "[icp] 截图 base64 解码失败(%s): %v\n", ev.Company, derr)
				} else {
					sink(CaptchaShot{Source: "icp", Company: ev.Company, Attempt: ev.Attempt,
						Kind: ev.Kind, Mode: ev.Mode, Distance: ev.Dist, Image: img})
				}
			}
		case "company_done":
			runs[ev.Company] = BrowserRun{Records: ev.Records, NoRecord: ev.NoRecord}
			out.OK++
		case "company_error":
			runs[ev.Company] = BrowserRun{Err: ev.Error}
			out.Fail++
		case "done":
			sawDone = true
			if ev.Fatal != "" {
				out.LogTail = ev.Fatal
			}
		}
	}
	_ = cmd.Wait()
	logMu.Lock()
	out.Runs = runs
	out.LogTail = clip(string(logTail), 3000)
	logMu.Unlock()
	if ctx.Err() != nil && !sawDone {
		// 超时被杀：没收到结果的都标记。
		for c, r := range runs {
			if r.Err == "" && r.Records == nil {
				runs[c] = BrowserRun{Err: "批量会话超时未完成"}
			}
		}
	}
	return out
}

// solveSliderFromFiles 读取脚本导出的验证码两图，用平台 captcha 包求解拖拽距离。
func solveSliderFromFiles(dir string) (int, error) {
	mainB64, err := os.ReadFile(filepath.Join(dir, "cap-main.b64"))
	if err != nil {
		return 0, fmt.Errorf("读取验证码主图失败: %w", err)
	}
	pieceB64, err := os.ReadFile(filepath.Join(dir, "cap-piece.b64"))
	if err != nil {
		return 0, fmt.Errorf("读取拼块图失败: %w", err)
	}
	mainImg, err := captcha.DecodeDataURL("data:image/png;base64," + string(mainB64))
	if err != nil {
		return 0, fmt.Errorf("主图解码失败: %w", err)
	}
	pieceImg, err := captcha.DecodeDataURL("data:image/png;base64," + string(pieceB64))
	if err != nil {
		return 0, fmt.Errorf("拼块图解码失败: %w", err)
	}
	res, err := captcha.SolveSlider(mainImg, pieceImg, captcha.SolveOptions{MinOffset: 40})
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(os.Stderr, "[icp] solve: distance=%d confidence=%.3f\n", res.Distance, res.Confidence)
	// 拼块 initial_x = 0（实测与主图左缘对齐），distance 即拖拽距离。
	return res.Distance, nil
}

type lineScanner struct {
	r   io.Reader
	buf []byte
}

func newLineScanner(r io.Reader) *lineScanner { return &lineScanner{r: r} }

func (s *lineScanner) Scan() bool {
	s.buf = s.buf[:0]
	b := make([]byte, 1)
	for {
		n, err := s.r.Read(b)
		if n > 0 {
			if b[0] == '\n' {
				return len(s.buf) > 0 || true
			}
			s.buf = append(s.buf, b[0])
			if len(s.buf) > 1<<20 {
				return true
			}
		}
		if err != nil {
			return len(s.buf) > 0
		}
	}
}

func (s *lineScanner) Text() string { return string(s.buf) }

// SortedCompanies 仅供调试输出用。
func SortedCompanies(m map[string]BrowserRun) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

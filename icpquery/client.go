package icpquery

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// Client 是备案系统查询的基础 HTTP 客户端：自动解加速乐 521 挑战（多轮），
// 维持 cookie 会话（__jsluid_s / __jsl_clearance_s），并对每次请求做保守间隔。
type Client struct {
	http    *http.Client
	jar     *cookiejar.Jar
	ua      string
	proxy   string // 可选出口代理（http/https/socks5），与平台全局代理一致
	minGap  time.Duration
	lastReq time.Time
}

// NewClient 创建客户端。proxy 为空时直连。timeout 控制单请求时长。
func NewClient(proxy string, timeout time.Duration) (*Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2:   false, // 政务站点对 h2 兼容性参差，统一走 h1
		DisableKeepAlives:   false,
	}
	if proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("代理地址无效: %w", err)
		}
		transport.Proxy = http.ProxyURL(pu)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		http:   &http.Client{Transport: transport, Timeout: timeout, Jar: jar},
		jar:    jar,
		ua:     browserUA,
		proxy:  proxy,
		minGap: queryInterval, // 备案系统公共查询限速，串行 + 间隔是底线
	}, nil
}

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

// queryInterval 是对备案系统两次请求之间的最小间隔（频控保守值）。
const queryInterval = 3 * time.Second

// jslMaxRounds 是 521 挑战自动求解的最大轮数（加速乐通常 1-3 轮，留余量）。
const jslMaxRounds = 6

// Get 发送 GET 并自动穿透加速乐 521 挑战。返回最终响应体。
// 返回值 err 为 nil 时 status 一定是 2xx/3xx 以外的「真实」响应。
func (c *Client) Get(ctx context.Context, rawURL string) (body string, status int, err error) {
	return c.do(ctx, http.MethodGet, rawURL, "", nil)
}

// PostJSON 发送 JSON POST 并自动穿透挑战。
func (c *Client) PostJSON(ctx context.Context, rawURL string, payload string, headers map[string]string) (body string, status int, err error) {
	return c.do(ctx, http.MethodPost, rawURL, payload, headers)
}

func (c *Client) do(ctx context.Context, method, rawURL, payload string, headers map[string]string) (string, int, error) {
	for round := 0; round <= jslMaxRounds; round++ {
		c.throttle()
		req, err := c.newRequest(ctx, method, rawURL, payload, headers)
		if err != nil {
			return "", 0, err
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return "", 0, fmt.Errorf("请求失败: %w", err)
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if readErr != nil {
			return "", resp.StatusCode, fmt.Errorf("读取响应失败: %w", readErr)
		}
		text := string(respBody)
		// 加速乐挑战：521，或 200/5xx 带挑战体（document.cookie 赋值 + location 重载）。
		if isJSLChallenge(resp.StatusCode, text) {
			cookies, solveErr := SolveJSLChallenge(text)
			if solveErr != nil {
				return text, resp.StatusCode, fmt.Errorf("第 %d 轮挑战求解失败: %w", round+1, solveErr)
			}
			if u, uerr := url.Parse(rawURL); uerr == nil {
				c.setCookies(u, cookies)
			}
			continue // 带新 cookie 重放
		}
		return text, resp.StatusCode, nil
	}
	return "", 0, fmt.Errorf("连续 %d 轮未通过加速乐挑战（站点可能改版，需更新求解器）", jslMaxRounds)
}

// isJSLChallenge 识别加速乐挑战响应。
func isJSLChallenge(status int, body string) bool {
	if status == 521 {
		return true
	}
	if status == 200 || status < 300 {
		return false
	}
	return strings.Contains(body, "document.cookie") &&
		(strings.Contains(body, "location.href") || strings.Contains(body, "location.reload") || strings.Contains(body, "setTimeout"))
}

func (c *Client) newRequest(ctx context.Context, method, rawURL, payload string, headers map[string]string) (*http.Request, error) {
	var req *http.Request
	var err error
	if payload == "" {
		req, err = http.NewRequestWithContext(ctx, method, rawURL, nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(payload))
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	req.Header.Set("Cache-Control", "no-cache")
	if payload != "" {
		req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	}
	for k, v := range headers {
		if k != "" && v != "" {
			req.Header.Set(k, v)
		}
	}
	if req.Header.Get("Referer") == "" {
		if u, uerr := url.Parse(rawURL); uerr == nil {
			req.Header.Set("Referer", u.Scheme+"://"+u.Host+"/")
		}
	}
	return req, nil
}

// Jar 返回会话 cookie jar，供调用方检查挑战 cookie 是否已写入。
func (c *Client) Jar() *cookiejar.Jar { return c.jar }

// setCookies 把求解出的 cookie 写进 jar（按 URL 的 host 域）。
func (c *Client) setCookies(u *url.URL, cookies map[string]string) {
	now := time.Now()
	var valid []*http.Cookie
	for name, value := range cookies {
		switch strings.ToLower(name) {
		case "path", "max-age", "expires", "domain", "samesite", "secure", "httponly":
			continue // 这些是属性名不是 cookie 名
		}
		valid = append(valid, &http.Cookie{Name: name, Value: value, Expires: now.Add(2 * time.Hour)})
	}
	if len(valid) > 0 {
		c.jar.SetCookies(u, valid)
	}
}

// throttle 保证两次真实请求之间至少间隔 queryInterval（频控防线）。
func (c *Client) throttle() {
	if gap := time.Since(c.lastReq); gap < c.minGap {
		time.Sleep(c.minGap - gap)
	}
	c.lastReq = time.Now()
}

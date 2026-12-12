package server

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"

	"github.com/Domren/jingwei/db"
)

// reverseShellRetryIntervalSeconds 是目标端重试间隔。
//
// 5 秒是权衡：太短会在平台不可用时把目标打爆（每秒几十次连接尝试会进目标的
// 连接日志和防火墙计数），太长则平台恢复后要等很久才连回来。
const reverseShellRetryIntervalSeconds = 5

// wrapReverseShellRetry 把一次性回连命令包成持续重试循环。
//
// 为什么需要：socat / nc / python 的回连命令连不上就**立即退出**。平台重启时
// 监听器消失（进程内资源），目标上的载荷早就退出了，重启后不可能自己回来，
// 只能重新投递——这正是「平台重启后反弹 shell 断了」的原因。
//
// 包一层 while 循环后，目标会一直重试到平台恢复监听。载荷投递时平台是活着的，
// 所以首次连接立即成功；之后哪怕平台重启、连接被断，循环也会在 5 秒后重连。
//
// 注意不要在这里加 `2>/dev/null`：部分载荷（如 bash 的 `&>/dev/tcp/...`）靠
// 自己的重定向工作，外层再套一层会把它的 stderr 吞掉，排障时看不到失败原因。
// 投递命令本身已经整体重定向到 /dev/null 了。
func wrapReverseShellRetry(payload string) string {
	return fmt.Sprintf("while true; do %s; sleep %d; done",
		payload, reverseShellRetryIntervalSeconds)
}

// startWithID 用指定的 ID 起监听器。启动恢复时必须用 DB 里的 ID，
// 否则 API 的 /api/reverse-shells/{id} 会对不上号。
func (r *reverseShellRegistry) startWithID(id int64, bindHost string, port int, kind string) (*ReverseShellListener, error) {
	if id <= 0 {
		return nil, errors.New("监听器 ID 必须为正")
	}
	if port <= 0 || port > 65535 {
		return nil, errors.New("监听端口必须在 1-65535 之间")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("监听 %s:%d 失败：%w", bindHost, port, err)
	}
	r.mu.Lock()
	l := &ReverseShellListener{
		ID: id, Host: bindHost, Port: port, Kind: kind,
		Status: "listening", CreatedAt: time.Now(), ln: ln,
	}
	r.listeners[id] = l
	// 恢复出来的 ID 可能比 nextID 大，要跟上，否则新监听器会撞号。
	if id > r.nextID {
		r.nextID = id
	}
	r.mu.Unlock()

	go l.acceptLoop()
	return l, nil
}

// restoreReverseShellListeners 在平台启动时重新监听重启前配置的端口。
//
// 只恢复配置，不恢复连接：连接是进程内资源，重启后不可能「仍然连着」。
// 目标端的载荷带重试循环（wrapReverseShellRetry），所以平台一恢复监听，
// 目标会在几秒内自己连回来。
//
// bind 失败（端口被别的进程占了）时把该行置为 enabled=false 并记下原因：
// 不置停用的话每次重启都会重复失败，界面上还会一直显示「在监听」，
// 看起来正常其实连不上。
func (s *Server) restoreReverseShellListeners(pg *db.DB) {
	if pg == nil {
		return
	}
	rows, err := pg.ListEnabledReverseShellListeners()
	if err != nil {
		log.Printf("[reverse-shell] 读取监听器配置失败: %v", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	restored, failed := 0, 0
	for _, row := range rows {
		if _, err := reverseShells.startWithID(row.ID, row.BindHost, row.Port, row.Kind); err != nil {
			failed++
			note := "重启恢复监听失败: " + err.Error()
			if derr := pg.DisableReverseShellListener(row.ID, note); derr != nil {
				log.Printf("[reverse-shell] 监听器 #%d 置停用失败: %v", row.ID, derr)
			}
			_ = pg.AddReverseShellEvent(row.ID, "restore_failed", "", note)
			log.Printf("[reverse-shell] 恢复监听器 #%d (%s:%d) 失败，已置停用: %v",
				row.ID, row.BindHost, row.Port, err)
			continue
		}
		restored++
		_ = pg.AddReverseShellEvent(row.ID, "restored", "", "平台重启后重新监听，等待目标重连")
	}
	log.Printf("[reverse-shell] 监听器恢复完成：成功 %d 个，失败 %d 个（目标端载荷带重试，会自动回连）",
		restored, failed)
}

package scanner

import (
	"context"
	"net"
	"testing"
	"time"
)

// 起一个只 accept、不说话的端口：模拟中间设备/蜜罐。
func listenSilent(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close() // 直接断开，不发任何字节
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

// 起一个按给定应答说话的端口。
func listenReply(t *testing.T, reply []byte) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Read(buf) // 读掉探测包
				_, _ = c.Write(reply)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func TestVerifyPortService_SilentPortIsNotVerified(t *testing.T) {
	ip, port := listenSilent(t)
	for _, svc := range []string{"redis", "rdp", "smb", "elasticsearch", "postgresql"} {
		ok, detail := VerifyPortService(context.Background(), ip, port, svc, 2*time.Second)
		if ok {
			t.Errorf("%s: 只连不说话的端口不应判为已确认（detail=%s）", svc, detail)
		}
	}
}

func TestVerifyPortService_ProtocolReplyIsVerified(t *testing.T) {
	cases := []struct {
		service string
		reply   []byte
	}{
		{"redis", []byte("+PONG\r\n")},
		{"memcached", []byte("VERSION 1.6.9\r\n")},
		{"zookeeper", []byte("imok")},
		{"elasticsearch", []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")},
		{"rdp", []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00}},
	}
	for _, c := range cases {
		ip, port := listenReply(t, c.reply)
		ok, detail := VerifyPortService(context.Background(), ip, port, c.service, 2*time.Second)
		if !ok {
			t.Errorf("%s: 有协议应答应判为已确认（detail=%s）", c.service, detail)
		}
	}
}

func TestVerifyPortService_WrongProtocolIsNotVerified(t *testing.T) {
	// 端口回的是 HTTP，但按 redis 核验：应答与协议不符，不能算确认。
	ip, port := listenReply(t, []byte("HTTP/1.1 200 OK\r\n\r\n"))
	ok, detail := VerifyPortService(context.Background(), ip, port, "redis", 2*time.Second)
	if ok {
		t.Errorf("协议不符不应确认（detail=%s）", detail)
	}
}

// 首连静默、次连说话：服务端先说话型协议（mysql）在扫描风暴后偶发首包缺失，
// 第二次连接必须重试而不是直接判「仅 TCP 可连」。
func TestVerifyPortService_RetriesSilentFirstConnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted++
			go func(n int, c net.Conn) {
				defer c.Close()
				if n == 1 {
					return // 第一条连接：accept 后保持静默（模拟被风暴拖住的服务端）
				}
				// mysql 是服务端先说话：第二条连接直接发问候包。
				_, _ = c.Write([]byte("J\x00\x00\x00\x0a11.8.6-MariaDB\x00"))
			}(accepted, c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	ok, detail := VerifyPortService(context.Background(), addr.IP.String(), addr.Port, "mysql", 2*time.Second)
	if !ok {
		t.Fatalf("首连静默后重连应能确认 mysql（detail=%s, accepted=%d）", detail, accepted)
	}
	if accepted != 2 {
		t.Fatalf("应恰好重试一次（accepted=%d）", accepted)
	}
}

func TestVerifyOpenPorts_MarksVerified(t *testing.T) {
	silentIP, silentPort := listenSilent(t)
	okIP, okPort := listenReply(t, []byte("+PONG\r\n"))
	open := []PortFinding{
		{IP: silentIP, Port: silentPort, Service: "redis"},
		{IP: okIP, Port: okPort, Service: "redis"},
		{IP: "10.0.0.1", Port: 3306, Service: "mysql", Banner: "5.7.0"}, // 被动已有 banner
	}
	confirmed, unconfirmed := VerifyOpenPorts(context.Background(), open, 4, 2*time.Second, nil)
	if confirmed != 2 {
		t.Errorf("confirmed=%d，期望 2（主动应答 + 被动 banner）", confirmed)
	}
	if unconfirmed != 1 {
		t.Errorf("unconfirmed=%d，期望 1（只连不说话）", unconfirmed)
	}
	if open[0].Verified {
		t.Error("只连不说话的端口 Verified 应为 false")
	}
	if !open[1].Verified {
		t.Error("有协议应答的端口 Verified 应为 true")
	}
	if !open[2].Verified {
		t.Error("已有 banner 的端口 Verified 应为 true")
	}
}

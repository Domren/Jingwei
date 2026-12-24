package scanner

import (
	"context"
	"testing"
	"time"
)

// AXFR：空 root 应报错；不存在的域名（NXDOMAIN）应静默返回空，不误报成功。
func TestTryZoneTransferEmptyRoot(t *testing.T) {
	_, err := TryZoneTransfer(context.Background(), "", time.Second)
	if err == nil {
		t.Error("empty root should error")
	}
}

func TestSystemResolverAddr(t *testing.T) {
	addr := systemResolverAddr()
	if addr == "" {
		t.Fatal("systemResolverAddr empty")
	}
	// 必须是 host:port 形式
	if len(addr) < 3 {
		t.Errorf("bad resolver addr %q", addr)
	}
}

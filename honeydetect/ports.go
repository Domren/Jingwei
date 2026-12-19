package honeydetect

import "sort"

// 端口维度是蜜罐判定里最弱的一环。
//
// 为什么不能只看端口数：真实的大型网关、CDN 节点、云主机、负载均衡同样会开几十
// 几百个端口；反过来，一个只开 22/80/443 的 Cowrie 蜜罐端口数完全正常。
// 所以端口维度设了得分上限 portDimensionCap——「只有端口多」永远到不了
// likely_honeypot（0.6），必须与 banner/header/body 签名或行为判据组合才会定性。

const (
	// portDimensionCap 端口维度得分上限，低于 likely_honeypot 阈值。
	portDimensionCap = 0.45

	// portsAllOpenMinScanned 全端口开放判据的最低扫描端口数。
	// 只扫 3 个端口全开说明不了任何问题，20 个以上才有统计意义。
	portsAllOpenMinScanned = 20

	// portsTooManyThreshold 单 IP 开放端口数超过它视为异常偏多。
	portsTooManyThreshold = 100

	// highRiskComboMin 同时开放的高危服务端口种类达到该值视为异常组合。
	highRiskComboMin = 5
)

// highRiskPorts 是「同一台机器上同时开这么多种就不正常」的服务端口：
// 数据库、容器编排、中间件管理面。真实业务主机极少把其中五种以上同时对外暴露。
var highRiskPorts = map[int]bool{
	// 数据库 / 存储
	3306: true, 1433: true, 1521: true, 5432: true, 6379: true,
	9200: true, 9300: true, 27017: true, 5984: true, 7474: true, 8086: true,
	// 容器与编排
	2375: true, 2376: true, 2379: true, 6443: true, 10250: true, 10255: true,
	// 中间件 / 管理面
	7001: true, 8848: true, 5601: true, 8161: true, 61616: true,
	50070: true, 8088: true, 9000: true, 9090: true, 3000: true,
}

// PortProfile 描述一个 IP 的端口开放情况。
type PortProfile struct {
	// OpenPorts 是实际开放的端口列表。
	OpenPorts []int
	// ScannedPorts 是本次扫描的端口总数（全端口扫描时远大于开放数）。
	ScannedPorts int
	// TooManyThreshold 单 IP 开放端口数超过它视为异常偏多；<=0 时用默认值。
	// 由调用方从设置项传入，保留运维调整口径的能力。
	TooManyThreshold int
}

// DetectPorts 给出端口维度的蜜罐评分。端口维度永远只产出弱信号，
// 单独命中不会把 Verdict 推到 likely_honeypot。
func DetectPorts(p PortProfile) Score {
	var signals []Signal
	open := len(p.OpenPorts)
	tooMany := p.TooManyThreshold
	if tooMany <= 0 {
		tooMany = portsTooManyThreshold
	}

	if p.ScannedPorts >= portsAllOpenMinScanned && open >= p.ScannedPorts {
		signals = append(signals, Signal{
			Source: "ports", Rule: "ports-all-open", Severity: "medium", Weight: 0.30,
			Detail: "扫描的端口全部开放，典型的蜜罐/全监听主机特征",
		})
	} else if open > tooMany {
		signals = append(signals, Signal{
			Source: "ports", Rule: "ports-too-many", Severity: "low", Weight: 0.20,
			Detail: "单 IP 开放端口数异常偏多，需结合服务特征确认",
		})
	}

	if n := countHighRiskPorts(p.OpenPorts); n >= highRiskComboMin {
		signals = append(signals, Signal{
			Source: "ports", Rule: "ports-highrisk-combo", Severity: "medium", Weight: 0.15,
			Detail: "同时暴露多种数据库/编排/管理面端口，真实业务主机很少这样配置",
		})
	}

	if len(signals) == 0 {
		return Score{Verdict: "clean"}
	}

	value := 0.0
	for _, s := range signals {
		value += s.Weight
	}
	if value > portDimensionCap {
		value = portDimensionCap
	}
	verdict := "clean"
	if value >= 0.3 {
		verdict = "suspicious"
	}
	return Score{Value: value, Signals: signals, Verdict: verdict}
}

// countHighRiskPorts 统计开放端口里高危服务端口的种类数（去重）。
func countHighRiskPorts(ports []int) int {
	seen := map[int]bool{}
	for _, p := range ports {
		if highRiskPorts[p] {
			seen[p] = true
		}
	}
	return len(seen)
}

// DistinctPorts 去重并排序端口列表，供 DetectPorts 使用。
func DistinctPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

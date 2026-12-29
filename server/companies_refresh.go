package server

// companies_refresh.go —— 企业「更新」：一键重跑 ICP 查询 + 子域名枚举 + 资产测绘。
//
// 背景：企业页原先只能手工编辑资产范围，范围变了要自己去 ICP 查询页、子域名枚举页、
// 漏扫页各点一遍。这里把三步串起来：点一次「更新」，三件事一起发起。
//
// 三步的分工：
//   1. ICP 查询   —— 按企业名查备案，命中域名自动登记为资产（会带出新的根域名）
//   2. 子域名枚举 —— 对已知根域名做枚举
//   3. 资产测绘   —— mode=recon 的漏扫任务，只做端口/服务探测与资产登记，不跑 POC
//
// ICP 查询走工信部备案系统，单次可能耗几分钟（上游超时 5 分钟），所以放后台 goroutine，
// 接口立刻返回已发起的任务清单——不让用户对着转圈等几分钟也不知道发生了什么。

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Domren/jingwei/db"
)

// companyRefreshResult 是「更新」的返回体。
type companyRefreshResult struct {
	CompanyID   int64    `json:"company_id"`
	CompanyName string   `json:"company_name"`
	ICPStarted  bool     `json:"icp_started"`
	ICPNote     string   `json:"icp_note,omitempty"`
	Domains     []string `json:"domains"`
	Nets        []string `json:"nets"`
	SubdomainID int64    `json:"subdomain_task_id,omitempty"`
	SubdomainOK bool     `json:"subdomain_created"`
	SubdomainErr string  `json:"subdomain_error,omitempty"`
	ScanID      int64    `json:"scan_task_id,omitempty"`
	ScanOK      bool     `json:"scan_created"`
	ScanErr     string   `json:"scan_error,omitempty"`
}

// collectCompanyTargets 汇总该企业可用于枚举/测绘的目标。
//
// 来源两处：企业范围规则（用户显式录入的授权范围）与该企业名下已有资产。
// 两者都算——范围里的域名可能还没测绘过，名下的资产也可能比范围新。
func (s *Server) collectCompanyTargets(companyID int64, scope []db.ScopeRule) (domains, nets []string) {
	domSeen := map[string]bool{}
	netSeen := map[string]bool{}

	addDomain := func(d string) {
		d = strings.TrimSpace(strings.ToLower(d))
		if d == "" || domSeen[d] {
			return
		}
		domSeen[d] = true
		domains = append(domains, d)
	}
	addNet := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || netSeen[n] {
			return
		}
		netSeen[n] = true
		nets = append(nets, n)
	}

	for _, r := range scope {
		switch r.Kind {
		case "domain":
			addDomain(r.Domain)
		case "ip", "cidr":
			if r.Net != "" {
				addNet(r.Net)
			}
		}
	}

	// 名下已有资产的根域名与 IP。
	as := s.assetStore()
	if as != nil {
		if rows, err := as.QueryByCompany(companyID, "", 5000, 0); err == nil {
			for _, a := range rows {
				if a.Type == "root_domain" || a.Type == "subdomain" {
					addDomain(a.RootDomain)
					if a.RootDomain == "" {
						addDomain(a.Domain)
					}
				}
				if a.Type == "ip" && a.IP != "" {
					addNet(a.IP)
				}
			}
		}
	}
	return domains, nets
}

// POST /api/companies/{id}/refresh
func (s *Server) refreshCompany(w http.ResponseWriter, r *http.Request) {
	cs := s.companyStore()
	if cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	c, err := cs.GetCompany(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c == nil {
		writeErr(w, 404, "company not found")
		return
	}
	scope, err := cs.GetScope(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	out := companyRefreshResult{CompanyID: c.ID, CompanyName: c.Name}
	domains, nets := s.collectCompanyTargets(id, scope)
	out.Domains = domains
	out.Nets = nets

	pg := s.pg(w)
	if pg == nil {
		return
	}

	// ---- 1) ICP 查询（后台）----
	// 按企业名查备案；查到的域名由 icpPersistAssets 自动登记为资产。
	// 放后台是因为上游单次可能几分钟，不能让「更新」按钮一直转圈。
	companyName := strings.TrimSpace(c.Name)
	if companyName != "" {
		out.ICPStarted = true
		out.ICPNote = "ICP 查询已在后台发起，完成后域名会自动登记为资产（可在 ICP 查询页查看记录）"
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
			defer cancel()
			res, qerr := s.icpQuery(ctx, companyName)
			if qerr != nil {
				s.icpRecord(companyName, nil, nil, 0, "company-refresh", 0, qerr)
				return
			}
			got, registered := s.icpPersistAssets(res, 0)
			s.icpRecord(companyName, res, got, registered, "company-refresh", 0, nil)
		}()
	} else {
		out.ICPNote = "企业名为空，跳过 ICP 查询"
	}

	// ---- 2) 子域名枚举 ----
	if len(domains) > 0 {
		task, serr := pg.CreateSubdomainTask(db.SubdomainTaskInput{
			Name:    "企业更新 · " + c.Name,
			Targets: domains,
			Options: map[string]any{},
		})
		if serr != nil {
			out.SubdomainErr = serr.Error()
		} else {
			out.SubdomainOK = true
			if task != nil {
				out.SubdomainID = task.ID
			}
			if s.subMgr != nil {
				s.subMgr.wakeup()
			}
		}
	} else {
		out.SubdomainErr = "没有可用根域名，跳过子域名枚举"
	}

	// ---- 3) 资产测绘（mode=recon）----
	// recon 只做端口/服务/HTTP 探测与资产登记关联，不跑 POC——「更新」要的是把资产摸清，
	// 不是顺手做一轮漏洞扫描。
	scanTargets := make([]string, 0, len(domains)+len(nets))
	scanTargets = append(scanTargets, domains...)
	scanTargets = append(scanTargets, nets...)
	if len(scanTargets) > 0 {
		task, serr := pg.CreateScanTask(db.ScanTaskInput{
			Name:        "企业更新 · " + c.Name,
			Targets:     scanTargets,
			Mode:        "recon",
			Fingerprint: true,
			// recon 不产出漏洞，CreateFindings 关掉避免生成空发现。
			CreateFindings: false,
			QueueClass:     "scan",
		})
		if serr != nil {
			out.ScanErr = serr.Error()
		} else {
			out.ScanOK = true
			if task != nil {
				out.ScanID = task.ID
			}
			if s.scanMgr != nil {
				s.scanMgr.wakeup()
			}
		}
	} else {
		out.ScanErr = "没有可用目标，跳过资产测绘"
	}

	writeJSON(w, 200, out)
}

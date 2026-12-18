package server

import (
	"regexp"
	"strings"

	"github.com/Domren/jingwei/pocparse"
)

// CVE PoC 入库后的「归类 + 指纹」：从 CVE 描述与模板自身信息推导
// 厂商 / 产品 / 漏洞类型 / 指纹词，写进 poc_catalog，供资产指纹匹配时选模板。
//
// 口径：宁可少填也不要瞎填——推导不出厂商时 vendor/product 留空，
// 指纹只放能对上资产技术栈的词，避免把无关 POC 塞进自动匹配。

type cvePocMeta struct {
	CVEID       string
	Description string
	Severity    string
}

// 常见厂商/产品关键词（小写匹配，值为展示名）。本土软件一并覆盖，
// 因为通报对象里它们占绝大多数。
var cvePocVendorKeywords = []struct {
	key    string
	vendor string
}{
	{"apache", "Apache"}, {"log4j", "Apache"}, {"tomcat", "Apache"}, {"struts", "Apache"},
	{"shiro", "Apache"}, {"solr", "Apache"}, {"kafka", "Apache"}, {"activemq", "Apache"},
	{"microsoft", "Microsoft"}, {"exchange", "Microsoft"}, {"sharepoint", "Microsoft"},
	{"iis", "Microsoft"}, {"asp.net", "Microsoft"}, {"outlook", "Microsoft"},
	{"vmware", "VMware"}, {"vcenter", "VMware"}, {"esxi", "VMware"},
	{"oracle", "Oracle"}, {"weblogic", "Oracle"}, {"mysql", "Oracle"},
	{"cisco", "Cisco"}, {"fortinet", "Fortinet"}, {"fortigate", "Fortinet"},
	{"ivanti", "Ivanti"}, {"atlassian", "Atlassian"}, {"confluence", "Atlassian"},
	{"jira", "Atlassian"}, {"bitbucket", "Atlassian"},
	{"wordpress", "WordPress"}, {"drupal", "Drupal"}, {"joomla", "Joomla"},
	{"thinkphp", "ThinkPHP"}, {"laravel", "Laravel"}, {"spring", "Spring"},
	{"fastjson", "Fastjson"}, {"ruoyi", "RuoYi"}, {"jeecg", "JeecgBoot"},
	{"openssh", "OpenSSH"}, {"nginx", "nginx"}, {"redis", "Redis"},
	{"postgresql", "PostgreSQL"}, {"elasticsearch", "Elasticsearch"},
	{"kubernetes", "Kubernetes"}, {"docker", "Docker"}, {"gitlab", "GitLab"},
	{"jenkins", "Jenkins"}, {"zimbra", "Zimbra"}, {"solarwinds", "SolarWinds"},
	{"palo alto", "Palo Alto"}, {"sonicwall", "SonicWall"}, {"citrix", "Citrix"},
	{"juniper", "Juniper"}, {"f5", "F5"}, {"hadoop", "Hadoop"}, {"rabbitmq", "RabbitMQ"},
	{"jboss", "JBoss"}, {"phpmyadmin", "phpMyAdmin"}, {"discuz", "Discuz"},
	{"phpcms", "PHPCMS"}, {"帝国cms", "帝国CMS"}, {"ecms", "帝国CMS"},
	{"pbootcms", "PbootCMS"}, {"aspcms", "AspCMS"}, {"kindeditor", "KindEditor"},
	{"ueditor", "UEditor"}, {"weengine", "微擎"}, {"微擎", "微擎"},
	{"泛微", "泛微OA"}, {"致远", "致远OA"}, {"用友", "用友"}, {"金蝶", "金蝶"},
	{"蓝凌", "蓝凌OA"}, {"万户", "万户OA"}, {"通达", "通达OA"},
	{"海康威视", "海康威视"}, {"hikvision", "海康威视"}, {"大华", "大华"},
	{"dahua", "大华"}, {"宇视", "宇视"}, {"锐捷", "锐捷"}, {"深信服", "深信服"},
	{"华为", "华为"}, {"奇安信", "奇安信"}, {"绿盟", "绿盟"}, {"安恒", "安恒"},
}

// 漏洞类型关键词 → 归类
var cvePocCategoryRules = []struct {
	pattern  *regexp.Regexp
	category string
}{
	{regexp.MustCompile(`(?i)remote code execution|\brce\b|代码执行|命令执行|command injection|反序列化|deserializ`), "RCE"},
	{regexp.MustCompile(`(?i)sql injection|\bsqli\b|sql\s*注入`), "SQL 注入"},
	{regexp.MustCompile(`(?i)cross[- ]site scripting|\bxss\b|跨站脚本`), "XSS"},
	{regexp.MustCompile(`(?i)server[- ]side request forgery|\bssrf\b|服务端请求伪造`), "SSRF"},
	{regexp.MustCompile(`(?i)path traversal|directory traversal|路径遍历|目录遍历|任意文件读取|local file inclusion|\blfi\b|文件包含`), "文件读取/路径遍历"},
	{regexp.MustCompile(`(?i)file upload|文件上传`), "未授权文件上传"},
	{regexp.MustCompile(`(?i)auth\w* bypass|认证绕过|登录绕过|权限绕过|privilege escalation|提权|越权|account takeover|账号接管`), "认证绕过/越权"},
	{regexp.MustCompile(`(?i)information disclosure|信息泄露|敏感信息|未授权访问`), "信息泄露"},
	{regexp.MustCompile(`(?i)buffer overflow|栈溢出|堆溢出|use[- ]after[- ]free|内存破坏`), "内存破坏"},
	{regexp.MustCompile(`(?i)denial of service|\bdos\b|拒绝服务`), "拒绝服务"},
}

var reCvePocProductWord = regexp.MustCompile(`[A-Za-z][A-Za-z0-9._-]{2,}`)

// cvePocClassify 推导厂商/产品/归类/指纹。返回值的 confidence 表示推导可信度。
func cvePocClassify(meta cvePocMeta, tpl *pocparse.Template) (vendor, product, category, fingerprint, confidence string) {
	hay := strings.ToLower(strings.Join([]string{
		meta.Description,
		tpl.Name,
		tpl.Description,
		strings.Join(tpl.Tags, " "),
	}, " "))

	for _, v := range cvePocVendorKeywords {
		if !strings.Contains(hay, v.key) {
			continue
		}
		vendor = v.vendor
		// 产品取厂商词后面紧跟的那个词（如 "Apache Log4j2" → Log4j2）
		if idx := strings.Index(hay, v.key); idx >= 0 {
			rest := hay[idx+len(v.key):]
			if m := reCvePocProductWord.FindString(rest); m != "" && !strings.EqualFold(m, v.key) {
				product = m
			}
		}
		if product == "" {
			product = v.vendor
		}
		break
	}

	for _, r := range cvePocCategoryRules {
		if r.pattern.MatchString(hay) {
			category = r.category
			break
		}
	}
	if category == "" {
		category = "其他"
	}

	fingerprint = strings.ToLower(strings.TrimSpace(strings.Join([]string{vendor, product}, " ")))
	if fingerprint == "" {
		// 没有厂商线索时，用模板标签里最像产品名的那个词兜底
		for _, tag := range tpl.Tags {
			t := strings.ToLower(strings.TrimSpace(tag))
			if t != "" && t != "cve" && !strings.HasPrefix(t, "cve-") {
				fingerprint = t
				break
			}
		}
	}

	switch {
	case vendor != "" && category != "其他":
		confidence = "high"
	case vendor != "" || category != "其他":
		confidence = "medium"
	default:
		confidence = "low"
	}
	return
}

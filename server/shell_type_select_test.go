package server

import "testing"

func TestNormalizeShellType(t *testing.T) {
	cases := map[string]string{
		"php":  "php",
		"PHP":  "php",
		" jsp": "jsp",
		"jspx": "jsp",
		"aspx": "aspx",
		"ashx": "aspx",
		"asmx": "aspx",
		"ASP":  "asp",
		"asp":  "asp",
		// 认不出来必须返回空串，交给自动选型；不能悄悄回落 php，
		// 否则「指定了但不支持」和「没指定」就分不清了。
		"":       "",
		"python": "",
		"cfm":    "",
	}
	for in, want := range cases {
		if got := normalizeShellType(in); got != want {
			t.Errorf("normalizeShellType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShellTypeFromURL(t *testing.T) {
	cases := map[string]string{
		"http://h/uploads/shell.php":   "php",
		"http://h/uploads/shell.phtml": "php",
		"http://h/cmd.jsp":             "jsp",
		"http://h/cmd.jspx":            "jsp",
		"http://h/cmd.aspx":            "aspx",
		"http://h/cmd.ashx":            "aspx",
		"http://h/cmd.asp":             "asp",
		"http://h/CMD.ASP":             "asp",
		"http://h/uploads/2026/12/":    "", // 目录，没有扩展名
		"http://h/":                    "",
		"":                             "",
		"http://h/a.php?x=1":           "php", // 查询串不应干扰
		"http://h/a.txt":               "",
		"not a url at all :::":         "",
	}
	for in, want := range cases {
		if got := shellTypeFromURL(in); got != want {
			t.Errorf("shellTypeFromURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShellTypeFromProducts(t *testing.T) {
	cases := []struct {
		name     string
		products []string
		want     string
	}{
		{"php", []string{"php"}, "php"},
		{"jsp 直接标记", []string{"jsp"}, "jsp"},
		{"jspx", []string{"jspx"}, "jsp"},
		{"tomcat 推断", []string{"tomcat"}, "jsp"},
		{"weblogic 推断", []string{"weblogic"}, "jsp"},
		{"java 推断", []string{"java"}, "jsp"},
		// ASP.NET 必须赢过 ASP：字符串里两者都有。
		{"asp.net 优先于 asp", []string{"asp", "asp.net"}, "aspx"},
		{"aspx 直接标记", []string{"aspx"}, "aspx"},
		{"iis 推断", []string{"iis"}, "aspx"},
		{"dotnet 推断", []string{"dotnet"}, "aspx"},
		{"经典 asp", []string{"asp"}, "asp"},
		// 直接语言标记优先于中间件推断：php 是确认过的运行时语言，
		// java/tomcat 只是中间件——同一个站点可能同时挂着 PHP 前端和 Java 后端。
		{"直接标记优先于中间件", []string{"java", "php"}, "php"},
		{"jsp 直接标记优先于 tomcat", []string{"tomcat", "jsp"}, "jsp"},
		// 顺序不能影响结果：DB 返回顺序不稳定。
		{"顺序无关", []string{"php", "java"}, "php"},
		{"无法判断", []string{"nginx", "apache-web-server"}, ""},
		{"空", nil, ""},
	}
	for _, c := range cases {
		if got := shellTypeFromProducts(c.products); got != c.want {
			t.Errorf("%s: shellTypeFromProducts(%v) = %q, want %q", c.name, c.products, got, c.want)
		}
	}
}

// TestResolveShellTypePriority 优先级：显式 > 落地扩展名 > 上传扩展名 > 指纹 > 默认。
func TestResolveShellTypePriority(t *testing.T) {
	// 显式指定永远赢，哪怕扩展名指向别的语言。
	if got, reason := resolveShellType(nil, "jsp",
		"http://h/shell.php", "http://h/upload.php", "http://h/"); got != "jsp" {
		t.Errorf("显式指定应优先，got %q (%s)", got, reason)
	}

	// 落地扩展名赢过上传入口：落地路径决定被什么解释器执行。
	if got, reason := resolveShellType(nil, "",
		"http://h/shell.jsp", "http://h/upload.php", "http://h/"); got != "jsp" {
		t.Errorf("落地扩展名应优先于上传入口，got %q (%s)", got, reason)
	}

	// 落地无扩展名时退回上传入口。
	if got, _ := resolveShellType(nil, "",
		"http://h/uploads/", "http://h/upload.aspx", "http://h/"); got != "aspx" {
		t.Errorf("应退回上传入口扩展名，got %q", got)
	}

	// 都没有、且没有 DB 指纹时回落 php（历史默认行为）。
	got, reason := resolveShellType(nil, "", "http://h/uploads/", "http://h/up", "http://h/")
	if got != "php" {
		t.Errorf("无任何线索应回落 php，got %q (%s)", got, reason)
	}

	// 认不出的显式值不应被当成 php 直接用——要落到后续推断，
	// 否则「指定了 python」会被静默换成 php。
	if got, _ := resolveShellType(nil, "python",
		"http://h/shell.jsp", "http://h/up", "http://h/"); got != "jsp" {
		t.Errorf("不认识的显式值应继续推断，got %q", got)
	}
}

// TestResolveShellTypeReasonAlwaysSet 选型理由必须始终给出，
// 注入是可审计动作，「为什么选了这种语言」要能回溯。
func TestResolveShellTypeReasonAlwaysSet(t *testing.T) {
	inputs := [][4]string{
		{"jsp", "http://h/a.php", "http://h/b", "http://h/"},
		{"", "http://h/a.php", "http://h/b", "http://h/"},
		{"", "http://h/a", "http://h/b", "http://h/"},
		{"", "", "", ""},
	}
	for _, in := range inputs {
		_, reason := resolveShellType(nil, in[0], in[1], in[2], in[3])
		if reason == "" {
			t.Errorf("输入 %v 的选型理由为空", in)
		}
	}
}

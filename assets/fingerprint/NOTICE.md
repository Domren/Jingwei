# 指纹规则库来源

`finger.yaml` 来自 [Hephaestus](https://github.com/qiwentaidi/Hephaestus)
（`backend/pkg/webscan/static/finger.yaml`），许可证为 **Apache License 2.0**，
原许可证全文见 `HEPHAESTUS-LICENSE`。

精卫在 S1 中把它作为资产指纹识别的规则库（9,962 条规则），通过
`cmd/fingerprint-import` 导入 `fingerprint_rules` 表；匹配器在 `fingerprint/` 包中实现，
支持 ARL/fofa 方言的 `body/header/title/status/banner/icon_hash` 条件与
`&&`/`||`/`!`/括号表达式。

导入命令（数据库启动后执行一次即可，规则表会随容器卷保留）：

```bash
go run ./cmd/fingerprint-import -yaml assets/fingerprint/finger.yaml \
  -dsn "$JINGWEI_PG_DSN"
```

规则库是外部资产：上游更新时重新导入即可，不需要改匹配器代码。

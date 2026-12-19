# Fingerprint data notice

本目录下的指纹数据嵌入 scanner 二进制，只用于本地技术识别，不外发。

## fingerprints_merged.json

来自 FLUX v5.4.6（ROOT4044），其 README 声明为 MIT License；FLUX 的合并指纹库
致谢 EHole 与 Veo 作为上游来源。原样嵌入，未改动。

## fingerprints_fingerprinthub.json

由 `tools/fp_convert_web.py` 从 **0x727/FingerprintHub**（MIT License，侦查守卫
ObserverWard 的指纹库）的 `web_fingerprint_v4.json` 转换而来，只保留能安全转成
被动关键字的规则：

- `word` matcher → `body` / `header` 关键字
- `favicon` matcher → `faviconhash`（MMH3 十进制）
- `regex` matcher → 仅当能抽出稳定字面量时转成 `body` 关键字，否则丢弃

## service_banners.json

由 `tools/fp_convert_service.py` 从同一仓库的 `service_fingerprint_v4.json` 提取，
**只收 `probe=null` 的条目**（不发包、只读服务端首包，与 scanner 的被动 banner
读取行为一致）。主动发包的探测（SNMP get-request 等）不收录。

正则按 Go RE2 兼容性预筛：含反向引用、前后瞻、原子组、占有量词、`(?x)` 扩展模式
的直接丢弃；加载时编译失败的规则也会被跳过。

## 重新生成

两个转换器都需要 FingerprintHub 仓库的原始 JSON：

```sh
python3 tools/fp_convert_web.py     /path/to/web_fingerprint_v4.json     scanner/fpdata/fingerprints_fingerprinthub.json
python3 tools/fp_convert_service.py /path/to/service_fingerprint_v4.json scanner/fpdata/service_banners.json
```

重新分发 Jingwei 时请保留本声明。

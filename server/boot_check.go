package server

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	pgdb "github.com/Domren/jingwei/db"
)

// BootReport 是启动对账的结果。
//
// 为什么要在启动时数一遍：「库里有指针、盘上没字节」是这套存储最危险的失败形态
// ——页面照常打开、报告照常下载，只有点进某条证据才会 500。等用户发现就已经
// 是事故了。启动时数一次，missing>0 就在日志里喊出来；整目录空则直接拒绝启动。
type BootReport struct {
	Findings    int
	Evidence    int
	Artifacts   int
	BlobRows    int
	BlobFiles   int
	BlobMissing int
}

// ReconcileBoot 对账「库里的 blob 指针」与「盘上的字节」。
//
// dir 是数据目录（blobs 在其下）。任何统计失败都不阻断启动——这是对账，不是
// 校验；唯一会返回错误的情况是「库里有对象、盘上一个文件都没有」**且 blobs 目录
// 本来就在**（blobsExisted）：
//   - 目录本来在、现在是空的  → 数据目录挂错/挂到空 volume，继续跑只会把新字节
//     写进错误的地方，必须拒绝启动；
//   - 目录本来不在、是这次新建的 → 首次部署或隔离测试环境，库里的行可能来自
//     别的数据目录，空目录是合法状态，照常启动只报数。
func ReconcileBoot(pg *pgdb.DB, dir string, blobsExisted bool) (BootReport, error) {
	var rep BootReport
	if pg == nil {
		return rep, nil
	}
	count := func(q string) int {
		var n int
		if err := pg.QueryRow(q).Scan(&n); err != nil && !errors.Is(err, sql.ErrNoRows) {
			log.Printf("[boot] 统计失败(%s): %v", q, err)
		}
		return n
	}
	rep.Findings = count(`SELECT COUNT(*) FROM findings`)
	rep.Evidence = count(`SELECT COUNT(*) FROM traffic_evidence_snapshots`)
	rep.Artifacts = count(`SELECT COUNT(*) FROM report_artifacts`)

	rows, err := pg.Query(`SELECT hash FROM blob_objects`)
	if err != nil {
		log.Printf("[boot] 读取 blob_objects 失败: %v", err)
		return rep, nil
	}
	defer rows.Close()
	hashes := make([]string, 0, 256)
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			log.Printf("[boot] 读取 blob hash 失败: %v", err)
			continue
		}
		hashes = append(hashes, h)
	}
	rep.BlobRows = len(hashes)

	root := filepath.Join(dir, "blobs")
	present := map[string]bool{}
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		name := info.Name()
		if strings.HasSuffix(name, ".bin") {
			present[strings.TrimSuffix(name, ".bin")] = true
		}
		return nil
	})
	rep.BlobFiles = len(present)
	for _, h := range hashes {
		if !present[h] {
			rep.BlobMissing++
		}
	}
	if blobsExisted && rep.BlobRows > 0 && rep.BlobFiles == 0 {
		return rep, fmt.Errorf("blobs 目录为空但库里有 %d 个对象（%s）——数据目录挂错了，拒绝启动", rep.BlobRows, root)
	}
	return rep, nil
}

// logBootReport 把对账结果打进启动日志，一行可读、可直接对上核对表。
func logBootReport(rep BootReport) {
	log.Printf("[boot] findings=%d evidence=%d artifacts=%d blob_rows=%d blob_files=%d missing=%d",
		rep.Findings, rep.Evidence, rep.Artifacts, rep.BlobRows, rep.BlobFiles, rep.BlobMissing)
	if rep.BlobMissing > 0 {
		log.Printf("[boot] 警告：%d 个 blob 记录找不到对应文件，相关报告/模板/截图读取会报「字节缺失」", rep.BlobMissing)
	}
}

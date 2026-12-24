// Package blob 是大对象（>100KB 的二进制/静态字节）的存储层。
//
// 分工（见 docs/规划-数据存储与生存性-20261208.md）：
//   - 结构化、要被 WHERE/JOIN 查的字段 → PostgreSQL 行；
//   - 只按 id 或 hash 取出的字节（报告 DOCX、证据正文、截图、上传模板）→ 这里；
//   - 数据库只保留 hash + size + mime + 引用计数。
//
// 三条硬规矩：
//  1. **内容寻址**：文件名就是 sha256，同字节天然去重，不会因重复导出多存几份。
//  2. **先字节后指针**：先把文件落稳（tmp→fsync→rename）再登记到 blob_objects。
//     反过来的话，库里会有一堆指向空路径的指针，而页面看起来一切正常。
//  3. **引用计数**：Put 使计数 +1，Release 使计数 -1；归零才删文件。
//     数据库删了记录、字节还在，是"孤儿"（按 created_at 由 GC 回收）；
//     字节没了、记录还在，是"失联"（读的时候必须报错，不能静默返回空）。
package blob

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ErrNotFound 表示对象不存在（记录层面）。
var ErrNotFound = errors.New("blob: 对象不存在")

// Object 是一个对象的元数据。Hash 同时是内容摘要与文件名。
type Object struct {
	Hash    string
	Size    int64
	Mime    string
	Refs    int
	Created string // RFC3339，便于日志与排查；空表示未取时间
}

// Store 是内容寻址存储。root 是数据目录下的 blobs/。
type Store struct {
	root string
	db   *sql.DB
}

// NewStore 构造存储。root 必须是绝对路径（与数据目录同样的理由：相对路径会漂移）。
// 目录不存在会创建——这是**存储根**，与"数据目录本身不存在"是两回事：
// 后者意味着挂载出错，必须由启动对账拒绝启动；前者是正常的首次初始化。
func NewStore(root string, db *sql.DB) (*Store, error) {
	if root == "" {
		return nil, errors.New("blob: 存储根为空")
	}
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("blob: 存储根必须是绝对路径：%s", root)
	}
	if db == nil {
		return nil, errors.New("blob: 需要数据库连接（blob_objects 表）")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("blob: 创建存储目录: %w", err)
	}
	return &Store{root: root, db: db}, nil
}

// path 返回 hash 对应的文件路径：两级分片，避免单目录几十万文件。
func (s *Store) path(hash string) string {
	prefix := hash
	if len(prefix) > 2 {
		prefix = prefix[:2]
	}
	return filepath.Join(s.root, prefix, hash+".bin")
}

// Put 写入字节并登记，引用计数 +1。同内容重复 Put 只存一份，但计数累加。
func (s *Store) Put(data []byte, mime string) (Object, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	dst := s.path(hash)

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return Object{}, fmt.Errorf("blob: 创建分片目录: %w", err)
	}
	// 已存在就不重写：内容寻址下同 hash 必然同字节，重写只会浪费 IO。
	if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
		if err := writeFileAtomic(dst, data); err != nil {
			return Object{}, err
		}
	}

	// 先字节后指针：走到这里文件已经在位，再写库。
	_, err := s.db.Exec(`
INSERT INTO blob_objects (hash, size, mime, ref_count)
VALUES ($1, $2, $3, 1)
ON CONFLICT (hash) DO UPDATE SET ref_count = blob_objects.ref_count + 1`,
		hash, len(data), mime)
	if err != nil {
		return Object{}, fmt.Errorf("blob: 登记对象: %w", err)
	}
	return Object{Hash: hash, Size: int64(len(data)), Mime: mime, Refs: 1}, nil
}

// Ref 对已有对象增加一次引用（用于"同一份字节被第二个漏洞/报告复用"）。
// 对象必须已存在：否则说明调用方跳过了 Put，属于编程错误。
func (s *Store) Ref(hash string) error {
	res, err := s.db.Exec(`UPDATE blob_objects SET ref_count = ref_count + 1 WHERE hash = $1`, hash)
	if err != nil {
		return fmt.Errorf("blob: 增加引用: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Release 减少一次引用；归零时删除记录与文件。
//
// 顺序是**先删记录、后删文件**：记录是权威，文件删失败只是留下孤儿（GC 可回收），
// 而反过来会出现"记录还在、文件已没"的失联状态，读的时候就是 500。
func (s *Store) Release(hash string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var refs int
	err = tx.QueryRow(`SELECT ref_count FROM blob_objects WHERE hash = $1 FOR UPDATE`, hash).Scan(&refs)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("blob: 读取引用数: %w", err)
	}
	if refs <= 1 {
		if _, err := tx.Exec(`DELETE FROM blob_objects WHERE hash = $1`, hash); err != nil {
			return fmt.Errorf("blob: 删除记录: %w", err)
		}
	} else {
		if _, err := tx.Exec(`UPDATE blob_objects SET ref_count = ref_count - 1 WHERE hash = $1`, hash); err != nil {
			return fmt.Errorf("blob: 减少引用: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if refs <= 1 {
		// 文件删不掉不影响"引用已释放"这个事实：孤儿由 GC 按时间清。
		_ = os.Remove(s.path(hash))
	}
	return nil
}

// Open 打开对象供读取。记录不存在报 ErrNotFound；记录在但文件缺失报一个
// 明确的"字节缺失"错误——页面要据此显示「文件缺失」，不能假装还在。
func (s *Store) Open(hash string) (io.ReadCloser, Object, error) {
	obj, err := s.Stat(hash)
	if err != nil {
		return nil, obj, err
	}
	f, err := os.Open(s.path(hash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, obj, fmt.Errorf("blob: 记录存在但字节缺失（hash=%s）", hash)
		}
		return nil, obj, err
	}
	return f, obj, nil
}

// Stat 读取元数据。
func (s *Store) Stat(hash string) (Object, error) {
	var o Object
	var created sql.NullTime
	err := s.db.QueryRow(
		`SELECT hash, size, mime, ref_count, created_at FROM blob_objects WHERE hash = $1`, hash).
		Scan(&o.Hash, &o.Size, &o.Mime, &o.Refs, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrNotFound
	}
	if err != nil {
		return o, err
	}
	if created.Valid {
		o.Created = created.Time.Format("2006-01-02T15:04:05Z07:00")
	}
	return o, nil
}

// writeFileAtomic 先写同目录临时文件、fsync，再 rename。
// 同目录是必须的：跨目录 rename 可能退化成"复制+删除"，失去原子性。
func writeFileAtomic(dst string, data []byte) error {
	tmp := dst + ".part"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("blob: 创建临时文件: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("blob: 写入: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("blob: fsync: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("blob: rename: %w", err)
	}
	return nil
}

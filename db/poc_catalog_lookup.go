package db

// POCCatalogByTemplateIDs 批量取国产 POC 目录元数据，供 POC 库统一视图关联展示。
func (d *DB) POCCatalogByTemplateIDs(ids []string) (map[string]POCCatalogEntry, error) {
	out := map[string]POCCatalogEntry{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT `+pocCatalogCols+` FROM poc_catalog WHERE template_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanPOCCatalog(rows)
		if err != nil {
			return nil, err
		}
		out[e.TemplateID] = e
	}
	return out, rows.Err()
}

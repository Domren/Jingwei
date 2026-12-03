package server

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const maxRemarkRunes = 2000

func normalizeRemark(value string) (string, error) {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > maxRemarkRunes {
		return "", fmt.Errorf("备注最多 %d 个字符", maxRemarkRunes)
	}
	return value, nil
}

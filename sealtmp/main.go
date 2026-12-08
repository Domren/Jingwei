package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/Domren/jingwei/db"
)

func main() {
	root := os.Getenv("ROOT")
	if len(root) < 32 {
		fmt.Fprintln(os.Stderr, "ROOT too short")
		os.Exit(2)
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		plain := sc.Text()
		if plain == "" {
			continue
		}
		s, err := db.Seal([]byte(root), db.SealPurposeLLMKey, plain)
		if err != nil {
			fmt.Fprintln(os.Stderr, "seal:", err)
			os.Exit(1)
		}
		fmt.Println(s)
	}
}

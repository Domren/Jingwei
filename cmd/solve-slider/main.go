// 用平台自带的 captcha.SolveSlider 求解工信部滑块验证码距离。
// 用法: solve-slider <背景图.png> <拼块.png>
package main

import (
	"fmt"
	"os"

	"github.com/Domren/jingwei/captcha"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "用法: solve-slider <背景图> <拼块图>")
		os.Exit(2)
	}
	bg, err := os.ReadFile(os.Args[1])
	if err != nil {
		fatal(err)
	}
	piece, err := os.ReadFile(os.Args[2])
	if err != nil {
		fatal(err)
	}
	res, err := captcha.SolveSlider(bg, piece, captcha.SolveOptions{})
	if err != nil {
		fatal(err)
	}
	fmt.Printf(`{"offset":%d,"distance":%d,"y":%d,"confidence":%.3f}`+"\n",
		res.Offset, res.Distance, res.Y, res.Confidence)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}

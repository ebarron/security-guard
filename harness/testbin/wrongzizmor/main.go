// wrongzizmor is a locked but protocol-incompatible tool fixture.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Print("zizmor 0.0.0\n")
		return
	}
	fmt.Print("[]")
}

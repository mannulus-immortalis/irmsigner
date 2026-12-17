package app

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func UniqueSignedFilename(input string, timestamp time.Time) (string, error) {
	extension := filepath.Ext(input)
	base := input[:len(input)-len(extension)]
	stamp := timestamp.Format("2006-01-02-150405")

	for n := 0; n < 100; n++ {
		suffix := ""
		if n > 0 {
			suffix = fmt.Sprintf("-%d", n)
		}
		name := fmt.Sprintf("%s.signed.%s%s%s", base, stamp, suffix, extension)
		_, err := os.Stat(name)
		if os.IsNotExist(err) {
			return name, nil
		}
		if err != nil {
			return "", err
		}
	}

	return "", fmt.Errorf("could not find an unused signed filename for %q", input)
}

package fileutil

import (
	"io"
	"os"
)

// SizeUnknown reports whether the size in info is not the size of the content
// of the regular file f. Files in virtual file systems, such as /proc, report
// a size of zero but have content. SizeUnknown moves f to its start.
func SizeUnknown(f *os.File, info os.FileInfo) (bool, error) {
	if info.Size() != 0 {
		return false, nil
	}
	n, err := f.Read(make([]byte, 1))
	if err != nil && err != io.EOF {
		return false, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	return n > 0, nil
}
